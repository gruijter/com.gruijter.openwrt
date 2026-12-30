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
            // Every router stores all devices, and a router that failed has an old copy
            const other = initialMacCache[d.mac];
            const isNewer = !other || (d.lastSeen || 0) > other.lastSeen || (d.lastSeen === other.lastSeen && !d.connected);
            if (d.mac && isNewer) initialMacCache[d.mac] = { ...d, lastSeen: d.lastSeen || 0 };
          }
        }
      } catch (e) {
        // ignore
      }
    }

    for (const d of Object.values(initialMacCache)) d.lastSeen = d.lastSeen || Date.now();
    Router.setPersistentMacCache(initialMacCache);
    this.knownDevices = Object.values(initialMacCache);

    this.log(`${this.id} driver has been initialized`);
  }

  /**
   * Logs in with what the user entered. A password or passphrase is used once and never stored: the router gets a key.
   * @param {object} data - host, port, username, password and privateKey.
   * @param {Device} [device] - The device to repair.
   * @returns {Promise<{router: Router, routerInfo: object, settings: object}>} A router that is logged in, and the settings for the next logins.
   */
  async connect(data, device) {
    const { password, host } = data;
    const username = data.username || 'root';
    const sshPort = Number(data.port) || 22;
    let { privateKey } = data;
    const router = new Router({
      host, sshPort, username, password, privateKey,
    });
    let routerInfo;
    try {
      await router.login();
      routerInfo = await router.getStaticRouterInfo();
      const isOther = (d) => d !== device && (d.getSettings().id || d.getData().id) === routerInfo.uniqueId;
      if (device && this.getDevices().some(isOther)) throw Object.assign(new Error('Another device has this router'), { code: 'routerInUse' });
      if (!privateKey || Router.hasPassphrase(privateKey)) {
        const tagPrefix = Router.getKeyTagPrefix(await this.homey.cloud.getHomeyId());
        privateKey = await router.installKey(tagPrefix);
        // Left by the previous login of this device or by a pairing that was not completed
        const inUse = this.getDevices().filter((d) => d !== device).map((d) => Router.getKeyTag(d.getSettings().privateKey)).filter(Boolean);
        await router.removeKeys(tagPrefix, [...inUse, Router.getKeyTag(privateKey)]).catch(this.error);
      }
    } catch (error) {
      await router.logout().catch(this.error);
      throw error;
    }
    return {
      router,
      routerInfo,
      settings: {
        host, sshPort, username, privateKey,
      },
    };
  }

  async onPair(session) {
    let deviceList = [];

    session.setHandler('getSettings', async () => null);

    session.setHandler('pairSettings', async (data) => {
      let router;
      try {
        const login = await this.connect(data);
        router = login.router;
        const { routerInfo } = login;
        const capabilities = this.getCapabilityList(routerInfo);
        deviceList = [{
          name: `${routerInfo.hostname}`,
          data: {
            id: routerInfo.uniqueId,
          },
          capabilities,
          store: { hostKey: router.hostKey },
          settings: {
            ...login.settings,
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
        await session.showView('list_devices');
        return null;
      } catch (error) {
        this.error(error);
        throw Error(this.translateError(error));
      } finally {
        if (router) await router.logout().catch(this.error);
      }
    });

    session.setHandler('list_devices', async () => {
      return deviceList;
    });
  }

  async onRepair(session, device) {
    session.setHandler('getSettings', async () => {
      const {
        host, sshPort, username, installPackages,
      } = device.getSettings();
      return {
        host, sshPort, username, installPackages: !!installPackages,
      };
    });

    session.setHandler('pairSettings', async (data) => {
      try {
        const { router, routerInfo, settings } = await this.connect(data, device);
        await router.logout().catch(this.error);
        await device.setLogin({ ...settings, id: routerInfo.uniqueId, installPackages: !!data.installPackages }, router.hostKey, !!data.detectRoles);
        return { done: true };
      } catch (error) {
        this.error(error);
        throw Error(this.translateError(error));
      }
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
      ...(info.isDhcpServer || info.isInternetRouter ? dhcpCaps : []),
      ...(info.isInternetRouter ? routerCaps : []),
      ...(info.isAp ? [...wifiCaps24, ...wifiCaps5] : []),
      ...(info.isAp && info.has6GHz ? wifiCaps6 : []),
    ];
  }

  /** @returns {Device|undefined} The router that blocks devices. */
  getBlockingRouter() {
    const routers = this.getDevices();
    const hasRoles = (...roles) => routers.find((d) => roles.every((role) => d.getSettings()[role]));
    return hasRoles('isInternetRouter', 'isFirewall') || hasRoles('isInternetRouter') || hasRoles('isFirewall');
  }

  /** Until the next poll of the router the other routers use this list. */
  updateBlockedMacs(routerId, macs, state, blockType = 'wan') {
    const list = this.blockedMacs.get(routerId);
    if (!list) return;
    for (const mac of macs) {
      const macClean = mac.toLowerCase().replace(/[:-]/g, '');
      const entry = { wan: false, lan: false, ...list.get(macClean) };
      if (blockType !== 'lan') entry.wan = state === 'block';
      if (blockType !== 'wan') entry.lan = state === 'block';
      list.set(macClean, entry);
    }
  }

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

    // A replaced router has another id than its Homey device
    for (const device of attachedDevices || []) device.routerId = routerId;
    this.knownDevices = Router.aggregateDevices(
      { routerId, routerName, isInternetRouter },
      attachedDevices,
      registeredRouterIds,
    );

    const blockingRouter = this.getBlockingRouter();
    const blockedMacs = blockingRouter && this.blockedMacs.get(blockingRouter.getData().id);
    const isExpected = !blockedMacs && !!blockingRouter?.getSettings().isFirewall;
    for (const device of this.knownDevices) {
      if (isExpected) {
        device.blockStatus = oldDevicesMap.get(device.mac)?.blockStatus;
      } else {
        const { wan, lan } = blockedMacs?.get(device.mac.toLowerCase().replace(/:/g, '')) || {};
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
