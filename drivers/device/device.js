'use strict';

const Homey = require('homey');
const Router = require('../../lib/openwrt');
const migrateCapabilities = require('../../lib/migrateCapabilities');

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

  /** @returns {object} Speeds in Mbit/s. */
  calculateSpeed(newstats, oldstats) {
    try {
      if (!oldstats) return null;
      const deltaTime = newstats.deviceTimestamp - oldstats.deviceTimestamp;
      if (!deltaTime || deltaTime < 1000) return null;

      const newRx = newstats?.traffic?.rxBytes || 0;
      const oldRx = oldstats?.traffic?.rxBytes || 0;
      const newTx = newstats?.traffic?.txBytes || 0;
      const oldTx = oldstats?.traffic?.txBytes || 0;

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
      if (hasTraffic && !this.lastSpeedStats) this.lastSpeedStats = { ...deviceInfo };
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

      const blockStatus = deviceInfo.blockStatus || 'none';

      const capabilityStates = {
        device_connected: isConnected,
        ip_address: isConnected ? (deviceInfo.ip || '') : '',
        name_in_router: deviceInfo.name || '',
        router_name: isConnected ? (deviceInfo.routerName || '') : '',
        port: isConnected ? (deviceInfo.port || '') : '',
        measure_link_speed: isConnected ? (parseInt(deviceInfo.linkSpeed, 10) || 0) : null,
        firewall_zone: isConnected ? (deviceInfo.firewallZone || '') : '',
        measure_connections: isConnected ? (deviceInfo?.traffic?.connections?.total || 0) : null,
        measure_signal_strength: (isConnected && isWifi) ? (deviceInfo?.wifi?.signal ?? null) : null,
        'measure_signal_strength.snr': (isConnected && isWifi) ? deviceInfo?.wifi?.snr : null,
        measure_upload_speed: isConnected ? nextWanUp : null,
        measure_download_speed: isConnected ? nextWanDown : null,
        onoff: isConnected,
        'measure_frequency.width': (isConnected && isWifi) ? (deviceInfo?.wifi?.rxChannelWidth || 0) : null,
        measure_mcs_index: (isConnected && isWifi) ? (deviceInfo?.wifi?.rxMcs ?? null) : null,
        active_online: isActive,
        'measure_frequency.band': (isConnected && isWifi) ? band : null,
        'onoff.block_wan': blockStatus === 'wan' || blockStatus === 'all',
        'onoff.block_lan': blockStatus === 'lan' || blockStatus === 'all',
      };

      Object.entries(capabilityStates).forEach((entry) => {
        this.setCapability(entry[0], entry[1]).catch(this.error);
      });
    } catch (error) {
      this.error(error);
    }
  }

  getMonitoredMacs(settings = this.getSettings()) {
    const mac = this.getData().id;
    const macs = new Set([mac]);
    if (settings.alias1) macs.add(settings.alias1.trim().toUpperCase());
    if (settings.alias2) macs.add(settings.alias2.trim().toUpperCase());
    if (settings.alias3) macs.add(settings.alias3.trim().toUpperCase());
    if (settings.alias4) macs.add(settings.alias4.trim().toUpperCase());
    return macs;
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
    const merged = { ...foundDevices[0] };
    merged.connected = false;
    merged.traffic = { rxBytes: null, txBytes: null, connections: { total: 0 } };
    let maxLinkSpeed = 0;
    let maxLastSeen = 0;
    let maxDeviceTimestamp = 0;

    for (const d of foundDevices) {
      if (d.connected) merged.connected = true;
      if (d.lastSeen > maxLastSeen) maxLastSeen = d.lastSeen;
      if (d.deviceTimestamp && d.deviceTimestamp > maxDeviceTimestamp) maxDeviceTimestamp = d.deviceTimestamp;

      if (d.traffic) {
        if (typeof d.traffic.rxBytes === 'number') merged.traffic.rxBytes = (merged.traffic.rxBytes || 0) + d.traffic.rxBytes;
        if (typeof d.traffic.txBytes === 'number') merged.traffic.txBytes = (merged.traffic.txBytes || 0) + d.traffic.txBytes;
        if (d.traffic.connections) {
          merged.traffic.connections.total += (d.traffic.connections.total || 0);
        }
      }

      const speed = parseInt(d.linkSpeed, 10) || 0;
      if (speed > maxLinkSpeed) maxLinkSpeed = speed;
    }

    merged.lastSeen = maxLastSeen;
    merged.deviceTimestamp = maxDeviceTimestamp;
    merged.linkSpeed = maxLinkSpeed;

    if (!merged.wifi) {
      const wifiDev = foundDevices.find((d) => d.wifi);
      if (wifiDev) {
        merged.wifi = wifiDev.wifi;
      }
    }

    if (!merged.firewallZone) {
      const fwDev = foundDevices.find((d) => d.firewallZone);
      if (fwDev) {
        merged.firewallZone = fwDev.firewallZone;
      }
    }

    if (!merged.blockStatus) {
      const d = foundDevices.find((dev) => dev.blockStatus);
      if (d) merged.blockStatus = d.blockStatus;
    }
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
    this.registerCapabilityListener('onoff.block_wan', async () => {
      await this.toggleBlock('wan');
    });
    this.registerCapabilityListener('onoff.block_lan', async () => {
      await this.toggleBlock('lan');
    });
    this.capabilityListenersRegistered = true;
  }

  async toggleBlock(type) {
    const cap = `onoff.block_${type}`;
    const currentState = this.getCapabilityValue(cap);
    const newState = currentState ? 'allow' : 'block';

    const routerDriver = this.homey.drivers.getDriver('router');
    const routers = routerDriver.getDevices();

    const hasRoles = (...roles) => routers.find((d) => roles.every((role) => d.getSettings()[role]));
    let routerDevice = hasRoles('isInternetRouter', 'isFirewall') || hasRoles('isInternetRouter') || hasRoles('isFirewall');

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

    await this.setCapabilityValue(cap, !currentState);
    try {
      await routerDevice.setDevice({ mac: this.getData().id, state: newState, blockType: type }, 'device');
    } catch (e) {
      await this.setCapabilityValue(cap, currentState);
      throw e;
    }
  }

};
