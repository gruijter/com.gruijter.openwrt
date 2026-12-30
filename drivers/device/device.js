'use strict';

const Homey = require('homey');
const Router = require('../../lib/openwrt');
const migrateCapabilities = require('../../lib/migrateCapabilities');

// nlbwmon refreshes its counters every 30s
const MIN_SPEED_INTERVAL = 25 * 1000;
const MAX_UNCHANGED_INTERVAL = 45 * 1000;

module.exports = class MyDevice extends Homey.Device {

  async onInit() {
    try {
      await migrateCapabilities(this, this.driver.ds.capabilities);
      this.applyTTLs(this.getSettings());
      this.registerListeners();
      this.registerCapabilityListeners();
      await this.setAvailable();
      this.log(`${this.getName()} has been initialized`);
    } catch (error) {
      this.error(error);
      this.restartDevice(60 * 1000).catch(this.error);
    }
  }

  async onAdded() {
    this.log(`${this.getName()} has been added`);
  }

  async onSettings({ oldSettings, newSettings, changedKeys }) {
    this.log(`${this.getName()} settings where changed`);
    this.applyTTLs(newSettings);
  }

  async onRenamed(name) {
    this.log(`${this.getName()} was renamed`);
  }

  async onDeleted() {
    this.log(`${this.getName()} has been deleted`);
    this.applyTTLs({});
    this.unregisterListeners();
  }

  onUninit() {
    this.unregisterListeners();
  }

  wait(ms) {
    return new Promise((resolve) => {
      this.homey.setTimeout(resolve, ms);
    });
  }

  async restartDevice(delay) {
    try {
      if (this.restarting) return;
      this.restarting = true;
      this.unregisterListeners();
      const dly = delay || 2000;
      this.log(`Device will restart in ${dly / 1000} seconds`);
      await this.wait(dly);
      this.restarting = false;
      this.onInit().catch(this.error);
    } catch (error) {
      this.error(error);
    }
  }

  /** @returns {object|null} Speeds in Mbit/s, or null if the counters may not have been refreshed yet. */
  calculateSpeed(newstats, oldstats) {
    try {
      if (!oldstats) return null;
      const deltaTime = newstats.deviceTimestamp - oldstats.deviceTimestamp;
      if (!deltaTime || deltaTime < MIN_SPEED_INTERVAL) return null;

      const newRx = newstats?.traffic?.rxBytes || 0;
      const oldRx = oldstats?.traffic?.rxBytes || 0;
      const newTx = newstats?.traffic?.txBytes || 0;
      const oldTx = oldstats?.traffic?.txBytes || 0;

      if (newRx === oldRx && newTx === oldTx && deltaTime < MAX_UNCHANGED_INTERVAL) return null;

      let wanDs = Math.round(((8 * (newRx - oldRx)) / deltaTime)) / 1000;
      let wanUs = Math.round(((8 * (newTx - oldTx)) / deltaTime)) / 1000;

      if (wanDs < 0 || Number.isNaN(wanDs)) wanDs = 0;
      if (wanUs < 0 || Number.isNaN(wanUs)) wanUs = 0;

      return {
        wanDs, wanUs, deltaTime,
      };
    } catch (error) {
      this.error(error);
      return null;
    }
  }

  async setCapability(capability, value) {
    if (this.hasCapability(capability) && value !== undefined) {
      await this.setCapabilityValue(capability, value)
        .catch((error) => {
          this.log(error, capability, value);
        });
    }
  }

  async updateHomeyDeviceState(deviceInfo) {
    try {
      if (deviceInfo.routerId) this.routerId = deviceInfo.routerId;
      const hasTraffic = deviceInfo.deviceTimestamp && typeof deviceInfo.traffic?.rxBytes === 'number';
      const isFirst = !this.lastSpeedStats || deviceInfo.deviceTimestamp < this.lastSpeedStats.deviceTimestamp
        || deviceInfo.trafficMacs !== this.lastSpeedStats.trafficMacs;
      if (hasTraffic && isFirst) this.lastSpeedStats = { ...deviceInfo };
      const speeds = hasTraffic ? this.calculateSpeed(deviceInfo, this.lastSpeedStats) : null;

      const isConnected = deviceInfo.connected || false;
      const isWifi = deviceInfo.connectedVia === 'wifi';

      if (speeds) {
        this.lastSpeedStats = { ...deviceInfo };
      }

      const currentWanUp = this.getCapabilityValue('measure_upload_speed') || 0;
      const currentWanDown = this.getCapabilityValue('measure_download_speed') || 0;

      const nextWanUp = speeds ? speeds.wanUs : currentWanUp;
      const nextWanDown = speeds ? speeds.wanDs : currentWanDown;

      const band = deviceInfo?.wifi?.frequency ? deviceInfo.wifi.frequency / 1000 : 0;

      const traffic = nextWanUp + nextWanDown;
      const thresholdLow = 0.01;
      const thresholdHigh = 0.1;
      const now = Date.now();

      if (!this.activityExpiry) this.activityExpiry = 0;
      if (!this.lowTrafficStart) this.lowTrafficStart = 0;

      if (speeds) {
        if (traffic > thresholdHigh) {
          this.activityExpiry = now + 90000;
          this.lowTrafficStart = 0;
        } else if (traffic > thresholdLow) {
          if (this.lowTrafficStart === 0) this.lowTrafficStart = now;
          if (now < this.activityExpiry || now - this.lowTrafficStart > 30000) {
            this.activityExpiry = now + 90000;
          }
        } else {
          this.lowTrafficStart = 0;
        }
      }

      const isActive = now < this.activityExpiry;

      const { blockStatus } = deviceInfo;
      const isBlocked = (type) => (blockStatus ? blockStatus === type || blockStatus === 'all' : undefined);

      const capabilityStates = {
        device_connected: isConnected,
        ip_address: (isConnected && deviceInfo.ip) || null,
        name_in_router: deviceInfo.name || null,
        router_name: (isConnected && deviceInfo.routerName) || null,
        port: (isConnected && deviceInfo.port) || null,
        measure_link_speed: (isConnected && parseInt(deviceInfo.linkSpeed, 10)) || null,
        firewall_zone: (isConnected && deviceInfo.firewallZone) || null,
        measure_connections: isConnected ? (deviceInfo?.traffic?.connections?.total || 0) : null,
        measure_signal_strength: (isConnected && isWifi) ? (deviceInfo?.wifi?.signal ?? null) : null,
        'measure_signal_strength.snr': (isConnected && isWifi) ? (deviceInfo?.wifi?.snr ?? null) : null,
        measure_upload_speed: isConnected ? nextWanUp : null,
        measure_download_speed: isConnected ? nextWanDown : null,
        onoff: isConnected,
        'measure_frequency.width': (isConnected && isWifi && deviceInfo?.wifi?.rxChannelWidth) || null,
        measure_mcs_index: (isConnected && isWifi) ? (deviceInfo?.wifi?.rxMcs ?? null) : null,
        active_online: isActive,
        'measure_frequency.band': (isConnected && isWifi && band) || null,
        'onoff.block_wan': isBlocked('wan'),
        'onoff.block_lan': isBlocked('lan'),
      };

      Object.entries(capabilityStates).forEach((entry) => {
        this.setCapability(entry[0], entry[1]).catch(this.error);
      });
    } catch (error) {
      this.error(error);
    }
  }

  getMonitoredMacs(settings = this.getSettings()) {
    const aliases = [settings.alias1, settings.alias2, settings.alias3, settings.alias4]
      .map((alias) => (alias || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase())
      .filter((alias) => alias.length === 12)
      .map((alias) => alias.match(/../g).join(':'));
    return new Set([this.getData().id, ...aliases]);
  }

  findDevices(knownDevices, macs) {
    if (Array.isArray(knownDevices)) {
      return knownDevices.filter((d) => macs.has(d.mac));
    }
    const foundDevices = [];
    for (const m of macs) {
      if (knownDevices[m]) foundDevices.push(knownDevices[m]);
    }
    return foundDevices;
  }

  mergeDeviceData(foundDevices) {
    const connected = foundDevices.filter((d) => d.connected);
    const live = connected.length > 0 ? connected : foundDevices;
    const sum = (values) => {
      const numbers = values.filter((value) => typeof value === 'number');
      return numbers.length > 0 ? numbers.reduce((total, value) => total + value, 0) : null;
    };
    const max = (values) => Math.max(0, ...values.map((value) => parseInt(value, 10) || 0));
    const isBlocked = (type) => foundDevices.every(({ blockStatus }) => blockStatus === type || blockStatus === 'all');

    const merged = {
      ...live[0],
      connected: connected.length > 0,
      lastSeen: max(foundDevices.map((d) => d.lastSeen)),
      deviceTimestamp: max(live.map((d) => d.deviceTimestamp)),
      linkSpeed: max(live.map((d) => d.linkSpeed)),
      wifi: live.find((d) => d.wifi)?.wifi,
      firewallZone: live.find((d) => d.firewallZone)?.firewallZone,
      trafficMacs: foundDevices.filter((d) => typeof d.traffic?.rxBytes === 'number').map((d) => d.mac).sort().join(),
      traffic: {
        // Counters only go up, so an offline MAC has to stay included
        rxBytes: sum(foundDevices.map((d) => d.traffic?.rxBytes)),
        txBytes: sum(foundDevices.map((d) => d.traffic?.txBytes)),
        connections: { total: sum(live.map((d) => d.traffic?.connections?.total)) || 0 },
      },
    };
    if (foundDevices.some((d) => !d.blockStatus)) merged.blockStatus = undefined;
    else merged.blockStatus = (isBlocked('all') && 'all') || (isBlocked('wan') && 'wan') || (isBlocked('lan') && 'lan') || 'none';
    return merged;
  }

  applyTTLs(settings) {
    for (const mac of this.getMonitoredMacs(settings)) {
      Router.setDeviceTTL(mac, settings.offline_after);
      Router.setKnownDeviceTTL(mac, settings.knownDevicesCacheTTL);
    }
  }

  unregisterListeners() {
    if (this.onKnownDevicesChanged) {
      const routerDriver = this.homey.drivers.getDriver('router');
      if (routerDriver) {
        routerDriver.removeListener('knownDevices', this.onKnownDevicesChanged);
      }
    }
  }

  registerListeners() {
    this.unregisterListeners();
    this.onKnownDevicesChanged = (knownDevices) => {
      const macs = this.getMonitoredMacs();
      const foundDevices = this.findDevices(knownDevices, macs);

      if (foundDevices.length > 0) {
        const merged = this.mergeDeviceData(foundDevices);
        this.updateHomeyDeviceState(merged).catch(this.error);
      }
    };
    const routerDriver = this.homey.drivers.getDriver('router');
    if (routerDriver) {
      routerDriver.on('knownDevices', this.onKnownDevicesChanged);
      if (routerDriver.knownDevices) this.onKnownDevicesChanged(routerDriver.knownDevices);
    }
  }

  async handleFlowAction({ action, args }) {
    if (this[action]) return this[action](args, 'flow');
    return Promise.reject(Error('action not found'));
  }

  registerCapabilityListeners() {
    if (this.capabilityListenersRegistered) return;
    for (const type of ['wan', 'lan']) {
      this.registerCapabilityListener(`onoff.block_${type}`, (value) => this.setBlocked(type, value));
    }
    // Presence cannot be switched, but "turn everything off" must not fail
    this.registerCapabilityListener('onoff', async () => {
      this.homey.setTimeout(() => {
        this.setCapability('onoff', this.getCapabilityValue('device_connected')).catch(this.error);
      }, 500);
    });
    this.capabilityListenersRegistered = true;
  }

  async setBlocked(type, value) {
    const cap = `onoff.block_${type}`;
    const currentState = this.getCapabilityValue(cap);

    const routerDriver = this.homey.drivers.getDriver('router');
    const routers = routerDriver.getDevices();
    let routerDevice = routerDriver.getBlockingRouter();

    if (!routerDevice) {
      if (this.routerId) {
        routerDevice = routers.find((d) => d.getData().id === this.routerId);
      }
      if (!routerDevice) {
        const routerName = this.getCapabilityValue('router_name');
        if (routerName) {
          routerDevice = routers.find((d) => d.getName() === routerName);
        }
      }
    }

    if (!routerDevice) throw new Error(this.homey.__('errors.routerNotFound'));

    await this.setCapabilityValue(cap, value);
    try {
      await routerDevice.setDevice({ mac: [...this.getMonitoredMacs()], state: value ? 'block' : 'allow', blockType: type }, 'device');
    } catch (e) {
      await this.setCapabilityValue(cap, currentState);
      throw e;
    }
  }

};
