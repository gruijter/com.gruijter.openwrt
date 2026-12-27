'use strict';

const Homey = require('homey');
const Router = require('../../lib/openwrt');

const commonCaps = [
  'uptime',
  'measure_temperature',
  'measure_cpu_utilization',
  'measure_cpu_scaling',
  'measure_mem_utilization',
];
const dhcpCaps = [
  'measure_attached_devices',
];
const routerCaps = [
  'alarm_connectivity',
  'measure_packet_errors',
  'measure_download_speed',
  'measure_upload_speed',
];
const wifiCaps24 = [
  'measure_attached_devices.wifi_2_4',
  'measure_data_rate.2_4',
  'measure_signal_strength.tx_2_4',
  'measure_signal_strength.noise_2_4',
  'measure_signal_strength.snr_2_4',
];
const wifiCaps5 = [
  'measure_attached_devices.wifi_5',
  'measure_data_rate.5',
  'measure_signal_strength.tx_5',
  'measure_signal_strength.noise_5',
  'measure_signal_strength.snr_5',
];
const wifiCaps6 = [
  'measure_attached_devices.wifi_6',
  'measure_data_rate.6',
  'measure_signal_strength.tx_6',
  'measure_signal_strength.noise_6',
  'measure_signal_strength.snr_6',
];

module.exports = class MyDriver extends Homey.Driver {

  async onInit() {
    this.flowQueue = [];
    this.isProcessingFlows = false;
    this.reportedRouters = new Set(); // router ids, since the app started
    this.unnamedDevices = new Map(); // MAC -> first seen
    this.blockedMacs = new Map(); // router id -> blocked MACs

    const devices = this.getDevices();
    const initialMacCache = {};
    for (const device of devices) {
      try {
        const knownDevices = await device.getStoreValue('knownDevices');
        if (knownDevices) {
          for (const d of Object.values(knownDevices)) {
            if (d.mac) {
              initialMacCache[d.mac] = {
                ...d,
                lastSeen: d.lastSeen || Date.now(),
              };
            }
          }
        }
      } catch (e) {
        // ignore
      }
    }

    Router.setPersistentMacCache(initialMacCache);
    this.knownDevices = Object.values(initialMacCache);

    this.log(`${this.id} driver has been initialized`);
  }

  async onPair(session) {
    let deviceList = [];

    session.setHandler('pairSettings', async (data) => {
      try {
        const username = data.username === '' ? 'root' : data.username;
        const { password, host, privateKey } = data;
        const sshPort = Number(data.port) || 22;
        const router = new Router({
          host, sshPort, username, password, privateKey,
        });
        await router.login();
        const routerInfo = await router.getStaticRouterInfo();
        const capabilities = this.getCapabilityList(routerInfo);
        deviceList = [{
          name: `${routerInfo.hostname}`,
          data: {
            id: routerInfo.uniqueId,
          },
          capabilities,
          store: { hostKey: router.hostKey },
          settings: {
            username,
            password,
            host,
            sshPort,
            privateKey,
            installPackages: !!data.installPackages,
            id: routerInfo.uniqueId,
            name: routerInfo.hostname,
            firmwareVersion: routerInfo.firmwareVersion || '',
            luciVersion: routerInfo.luciVersion || '',
            model: routerInfo.model || '',
            architecture: routerInfo.architecture || '',
            totalMemoryMB: routerInfo?.totalMemoryMB || '',
            pollingInterval: 15,
            isInternetRouter: !!routerInfo.isInternetRouter,
            isDhcpServer: !!routerInfo.isDhcpServer,
            isFirewall: !!routerInfo.isFirewall,
            isAp: !!routerInfo.isAp,
          },
        }];
        await router.logout().catch(this.error);
        await session.showView('list_devices');
        return deviceList;
      } catch (error) {
        this.error(error);
        throw Error(this.translateError(error));
      }
    });

    session.setHandler('list_devices', async () => {
      return deviceList;
    });
  }

  /**
   * @param {Error} error
   * @returns {string} Message in the language of the user.
   */
  translateError(error) {
    const key = `errors.${error.code || 'commandFailed'}`;
    const text = this.homey.__(key);
    return text && text !== key ? text : this.homey.__('errors.commandFailed');
  }

  /**
   * @param {object} info - Static router info.
   * @returns {string[]} The capabilities for this router, in tile order.
   */
  getCapabilityList(info) {
    return [
      ...commonCaps.filter((cap) => cap !== 'measure_cpu_scaling' || info.supportsCpuScaling),
      ...(info.isDhcpServer ? dhcpCaps : []),
      ...(info.isInternetRouter ? routerCaps : []),
      ...(info.isAp ? [...wifiCaps24, ...wifiCaps5] : []),
      ...(info.isAp && info.has6GHz ? wifiCaps6 : []),
    ];
  }

  // The flow cards only offer routers with this tile, so an access point cannot start them
  getFlowRouters(device, routerDevice) {
    const routers = this.getDevices();
    const own = routers.find((d) => d.getData().id === device.routerId) || routerDevice;
    if (own.hasCapability('measure_attached_devices')) return [own];
    return routers.filter((d) => d.hasCapability('measure_attached_devices'));
  }

  triggerFlow(triggerName, device, tokens, logMessage) {
    this.flowQueue.push({
      triggerName, device, tokens, logMessage,
    });
    this.processFlowQueue().catch(this.error);
  }

  async processFlowQueue() {
    if (this.isProcessingFlows) return;
    this.isProcessingFlows = true;
    while (this.flowQueue.length > 0) {
      const {
        triggerName, device, tokens, logMessage,
      } = this.flowQueue.shift();
      if (logMessage) this.log(logMessage);
      try {
        if (this.homey.app[triggerName]) {
          await this.homey.app[triggerName](device, tokens);
        }
      } catch (e) {
        this.error(e);
      }
      await new Promise((resolve) => {
        this.homey.setTimeout(resolve, 50);
      });
    }
    this.isProcessingFlows = false;
  }

  async aggregateAttachedDevices(routerDevice, routerInfo, attachedDevices) {
    const routerId = routerDevice.getData().id;
    const routerName = routerDevice.getName();
    const isInternetRouter = !!routerDevice.getSettings().isInternetRouter;
    const registeredRouterIds = this.getDevices().map((d) => d.getData().id);

    if (routerInfo.blockedMacs) this.blockedMacs.set(routerId, routerInfo.blockedMacs);

    const nameTimeout = 2000 * Math.max(...this.getDevices().map((d) => Number(d.getSettings().pollingInterval) || 15));

    this.reportedRouters.add(routerId);
    const oldDevicesMap = new Map(this.knownDevices.map((d) => [d.mac, d]));

    this.knownDevices = Router.aggregateDevices(
      { routerId, routerName, isInternetRouter },
      attachedDevices,
      registeredRouterIds,
    );

    if (this.blockedMacs.size > 0) {
      const lists = [...this.blockedMacs].filter(([id]) => registeredRouterIds.includes(id)).map(([, list]) => list);
      for (const device of this.knownDevices) {
        const macClean = device.mac.toLowerCase().replace(/:/g, '');
        const wan = lists.some((list) => list.get(macClean)?.wan);
        const lan = lists.some((list) => list.get(macClean)?.lan);
        device.blockStatus = (wan && lan && 'all') || (wan && 'wan') || (lan && 'lan') || 'none';
      }
    }

    for (const device of this.knownDevices) {
      const isWaiting = this.unnamedDevices.has(device.mac);
      const oldDevice = isWaiting ? undefined : oldDevicesMap.get(device.mac);
      const isConnected = device.connected;
      const wasConnected = oldDevice?.connected;

      const isMoved = isConnected && wasConnected && device.connectedVia === 'wifi' && oldDevice.connectedVia === 'wifi'
        && this.reportedRouters.has(oldDevice.routerId) && oldDevice.routerId !== device.routerId;

      if (isConnected === wasConnected && oldDevice && !isMoved) continue;

      // An access point does not know names: give the main router time to report the new device
      if (!oldDevice && isConnected && (!device.name || device.name === 'unknown')) {
        if (!isWaiting) this.unnamedDevices.set(device.mac, Date.now());
        if (Date.now() - this.unnamedDevices.get(device.mac) < nameTimeout) continue;
      }
      this.unnamedDevices.delete(device.mac);

      const tokens = {
        mac: device.mac,
        name: device.name,
        ip: device.ip,
        routerName: device.routerName || routerDevice.getName(),
        port: device.port || '',
        linkSpeed: parseInt(device.linkSpeed, 10) || 0,
        wifiSsid: device.wifi?.ssid || '',
        wifiSignal: device.wifi?.signal || 0,
        wifiSnr: device.wifi?.snr || 0,
        rxBytes: device.traffic?.rxBytes || 0,
        txBytes: device.traffic?.txBytes || 0,
        network: device.network ? JSON.stringify(device.network) : '',
        firewallZones: device.firewallZones ? JSON.stringify(device.firewallZones) : '',
      };
      const flowRouters = this.getFlowRouters(device, routerDevice);
      const trigger = (id, extraTokens, message) => flowRouters.forEach((router) => {
        this.triggerFlow(id, router, { ...tokens, ...extraTokens }, message);
      });

      const label = `${device.mac}, ${device.name}`;
      if (isMoved) {
        trigger('trigger_device_changed_ap', { previousRouterName: oldDevice.routerName || '' }, `Device moved: ${label}, ${oldDevice.routerName} to ${device.routerName}`);
        continue;
      }
      if (!oldDevice && isConnected) trigger('trigger_device_new_detected', {}, `New device detected: ${label}`);
      if (isConnected && !wasConnected) trigger('trigger_device_came_online', {}, `Device connected: ${label}, ${device.ip}`);
      else if (!isConnected && wasConnected) trigger('trigger_device_went_offline', {}, `Device disconnected: ${label}`);
    }

    this.emit('knownDevices', this.knownDevices);

    return this.knownDevices;
  }
};
