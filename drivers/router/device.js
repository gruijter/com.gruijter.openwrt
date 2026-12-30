/*
Copyright 2026, Robin de Gruijter (gruijter@hotmail.com)

This file is part of com.gruijter.openwrt.

com.gruijter.openwrt is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

com.gruijter.openwrt is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with com.gruijter.openwrt.  If not, see <http://www.gnu.org/licenses/>.
*/

'use strict';

const { Device } = require('homey');

const Router = require('../../lib/openwrt');
const migrateCapabilities = require('../../lib/migrateCapabilities');

const SYS_INFO_INTERVAL = 60 * 60 * 1000;
const STORE_INTERVAL = 15 * 60 * 1000;
const STORE_PRESENCE_INTERVAL = 5 * 60 * 1000;
const STORE_NEW_DEVICE_INTERVAL = 60 * 1000;
const INSTALL_RETRY_INTERVAL = 7 * 24 * 60 * 60 * 1000;
const SYS_INFO_KEYS = ['name', 'firmwareVersion', 'luciVersion', 'model', 'architecture', 'totalMemoryMB'];
const PACKAGES = ['nlbwmon', 'etherwake'];
const LOGIN_ERRORS = ['authFailed', 'invalidKey'];
const ROLE_KEYS = ['isInternetRouter', 'isDhcpServer', 'isFirewall', 'isAp'];

class RouterDevice extends Device {

  async onInit() {
    this.initRun = (this.initRun || 0) + 1;
    const run = this.initRun;
    try {
      await this.destroyListeners();
      this.busy = false;
      this.skipCounter = 0;
      this.watchDogCounter = 10;
      this.routerStatsHistory = [];
      const pollingInterval = this.getSettings().pollingInterval || 15;
      const options = {
        ...this.getSettings(),
        // The last detected role, which the user can have overruled in the settings
        ...this.getStoreValue('detectedRoles'),
        deviceCacheTTL: Math.max(60, 5 * pollingInterval),
        hostKey: this.getStoreValue('hostKey') || '',
      };
      if (!this.router) this.router = new Router(options);
      this.router.updateOptions(options);
      let sysInfo = await this.router.getStaticRouterInfo();
      if (this.router.hostKey !== this.getStoreValue('hostKey')) await this.setStoreValue('hostKey', this.router.hostKey);
      // Devices from before the key login still have a password, which a key without passphrase does not need
      if (options.password && options.privateKey && !Router.hasPassphrase(options.privateKey)) await this.setSettings({ password: '' });
      this.removeOldKey().catch(this.error);
      await this.updateSysInfo(sysInfo);
      if (await this.installPackages(sysInfo)) sysInfo = await this.router.getStaticRouterInfo();
      await migrateCapabilities(this, this.driver.getCapabilityList({ ...sysInfo, ...this.getRoles() }));
      this.lastSysInfoTm = Date.now();
      this.lastStoreTm = Date.now();
      if (run !== this.initRun) return;
      this.registerListeners();
      if (this.deleted || this.restarting) return;
      this.startPolling(pollingInterval).catch(this.error);
      this.log(`${this.getName()} has been initialized`);
    } catch (error) {
      this.error(error);
      if (run !== this.initRun) return; // A repair already started a new run
      const text = LOGIN_ERRORS.includes(error.code) ? this.homey.__('errors.repair') : this.driver.translateError(error);
      this.setUnavailable(text).catch(() => null);
      this.restartDevice(60 * 1000).catch(this.error);
    }
  }

  /**
   * Installs the packages that this router needs if the user allows it, at most once per firmware version or week.
   * @returns {Promise<boolean>} True if something was installed.
   */
  async installPackages(sysInfo) {
    if (!this.getSettings().installPackages) return false;
    const missing = [];
    const roles = this.getRoles();
    if (sysInfo.isInternetRouter && roles.isInternetRouter && !sysInfo.isNlbwmonInstalled) missing.push('nlbwmon');
    if (sysInfo.isDhcpServer && roles.isDhcpServer && !sysInfo.etherWakePath) missing.push('etherwake');
    let installed = false;
    for (const name of missing) {
      const key = `install_${name}`;
      const last = this.getStoreValue(key);
      if (last && last.firmware === sysInfo.firmwareVersion && Date.now() - last.time < INSTALL_RETRY_INTERVAL) continue;
      await this.setStoreValue(key, { firmware: sysInfo.firmwareVersion, time: Date.now() });
      this.log(`installing ${name} on ${this.getName()}`);
      try {
        await this.router.installPackage(name);
        installed = true;
      } catch (error) {
        this.error(error);
      }
    }
    return installed;
  }

  /** @returns {number} Time in ms between two writes of the known devices, which send the whole store. */
  getStoreInterval() {
    if (this.macs !== this.storedMacs) return STORE_NEW_DEVICE_INTERVAL;
    return this.presence === this.storedPresence ? STORE_INTERVAL : STORE_PRESENCE_INTERVAL;
  }

  async storeKnownDevices() {
    this.lastStoreTm = Date.now();
    if (!this.knownDevices || Object.keys(this.knownDevices).length === 0 || this.knownDevices === this.storedDevices) return;
    this.storedDevices = this.knownDevices;
    this.storedPresence = this.presence;
    this.storedMacs = this.macs;
    await this.setStoreValue('knownDevices', this.knownDevices);
  }

  async onUninit() {
    this.log('Device unInit', this.getName());
    await this.stopPolling();
    await this.storeKnownDevices();
    await this.destroyListeners();
  }

  async onAdded() {
    this.log(`${this.getName()} has been added`);
  }

  async onSettings({ oldSettings, newSettings, changedKeys }) {
    this.log(`${this.getName()} settings where changed`, changedKeys);
    this.keepOldLogin(oldSettings);
    if (changedKeys.includes('host') || changedKeys.includes('sshPort')) await this.unsetStoreValue('hostKey');
    if (changedKeys.includes('installPackages')) {
      await this.allowPackageRetry();
    }
    this.restartDevice(3 * 1000).catch(this.error);
    return this.homey.__('settings.restart');
  }

  async allowPackageRetry() {
    for (const name of PACKAGES) await this.unsetStoreValue(`install_${name}`);
  }

  /** Keeps the login that is replaced, to remove its key from the router once the new login works. */
  keepOldLogin({
    host, sshPort, username, privateKey,
  }) {
    if (this.oldLogin || !Router.getKeyTag(privateKey)) return;
    this.oldLogin = {
      host, sshPort, username, privateKey, hostKey: this.getStoreValue('hostKey') || '',
    };
  }

  async removeOldKey() {
    const { oldLogin } = this;
    if (!oldLogin) return;
    this.oldLogin = null;
    const tag = Router.getKeyTag(oldLogin.privateKey);
    if (tag === Router.getKeyTag(this.getSettings().privateKey)) return;
    const router = new Router(oldLogin);
    try {
      await router.removeKeys(tag);
    } catch (error) {
      this.log('The previous key is not on the router', error.message);
    } finally {
      await router.logout();
    }
  }

  /** Stores the login after a repair. The password of a device from before the key login is erased. */
  async setLogin(settings, hostKey, detectRoles = false) {
    this.keepOldLogin(this.getSettings());
    await this.setSettings({ ...settings, password: '' });
    await this.setStoreValue('hostKey', hostKey);
    if (detectRoles) await this.unsetStoreValue('detectedRoles'); // The next start overwrites the role settings
    await this.allowPackageRetry(); // The router can be reset or replaced
    this.initRun += 1;
    if (this.skipWait) this.skipWait();
    else this.restartDevice(1000).catch(this.error);
  }

  async onDeleted() {
    this.deleted = true;
    await this.stopPolling();
    const keyTag = Router.getKeyTag(this.getSettings().privateKey);
    if (keyTag && this.router) await this.router.removeKeys(keyTag).catch(this.error);
    await this.destroyListeners();
    this.log('Device deleted', this.getName());
  }

  async startPolling(interval) {
    this.homey.clearInterval(this.intervalIdPoll);
    this.log(`start polling ${this.getName()} @${interval} seconds interval`);
    await this.doPoll().catch(this.error);
    if (this.deleted || this.restarting) return;
    this.homey.clearInterval(this.intervalIdPoll);
    this.intervalIdPoll = this.homey.setInterval(() => {
      this.doPoll().catch(this.error);
    }, interval * 1000);
  }

  async stopPolling() {
    this.log(`Stop polling ${this.getName()}`);
    this.homey.clearInterval(this.intervalIdPoll);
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
      const skipped = new Promise((resolve) => {
        this.skipWait = resolve;
      });
      await this.stopPolling();
      await this.storeKnownDevices();
      const dly = delay || 2000;
      this.log(`Device will restart in ${dly / 1000} seconds`);
      await Promise.race([this.wait(dly), skipped]);
      this.skipWait = null;
      this.restarting = false;
      if (this.deleted) return;
      this.onInit().catch(this.error);
    } catch (error) {
      this.error(error);
    }
  }

  async doPoll() {
    try {
      if (this.watchDogCounter <= 0) {
        this.log('watchdog triggered, restarting Homey device now');
        this.setUnavailable(this.homey.__('errors.connectionError')).catch(() => null);
        this.restartDevice(60 * 1000).catch(this.error);
        return;
      }
      const now = Date.now();
      if (this.busy) {
        this.watchDogCounter -= 1;
        this.skipCounter += 1;
        if (this.skipCounter > 1) this.log(`${this.getName()} skipping multiple polls`, this.skipCounter, this.watchDogCounter);
        return;
      }
      this.busy = true;
      this.skipCounter = 0;
      if (now - this.lastStoreTm > this.getStoreInterval()) await this.storeKnownDevices();
      if (now - this.lastSysInfoTm > SYS_INFO_INTERVAL) {
        const sysInfo = await this.router.getStaticRouterInfo();
        this.lastSysInfoTm = now;
        if (await this.updateSysInfo(sysInfo)) this.restartDevice(2 * 1000).catch(this.error);
      }
      const { routerInfo, attachedDevices } = await this.router.getRouterStatus();
      await this.driver.aggregateAttachedDevices(this, routerInfo, attachedDevices);
      await this.updateHomeyDeviceState({ ...routerInfo });
      this.setAvailable().catch(() => null);
      this.watchDogCounter = 10;
      this.busy = false;
    } catch (error) {
      this.watchDogCounter -= 1;
      this.busy = false;
      this.error('Poll error', error.message);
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

  /** @returns {object} Speeds in Mbit/s, empty if they cannot be measured yet. */
  calculateSpeed(newstats, oldstats) {
    try {
      if (!oldstats) return {};
      const deltaTime = newstats.timestamp - oldstats.timestamp;
      if (deltaTime <= 0) return {};
      // Other counters after a WAN failover
      if (newstats?.wan?.interface !== oldstats?.wan?.interface) return {};

      const newRx = newstats?.wan?.stats?.rxBytes || 0;
      const oldRx = oldstats?.wan?.stats?.rxBytes || 0;
      const newTx = newstats?.wan?.stats?.txBytes || 0;
      const oldTx = oldstats?.wan?.stats?.txBytes || 0;

      let wanDs = Math.round(((8 * (newRx - oldRx)) / deltaTime)) / 1000;
      let wanUs = Math.round(((8 * (newTx - oldTx)) / deltaTime)) / 1000;

      const getErrors = (stats) => (stats?.rxErrors || 0) + (stats?.rxDrops || 0) + (stats?.txErrors || 0) + (stats?.txDrops || 0);
      const newErrors = getErrors(newstats?.wan?.stats);
      const oldErrors = getErrors(oldstats?.wan?.stats);
      let wanErrorRate = Math.round((newErrors - oldErrors) * (60000 / deltaTime));

      if (wanDs < 0 || Number.isNaN(wanDs)) wanDs = 0;
      if (wanUs < 0 || Number.isNaN(wanUs)) wanUs = 0;
      if (wanErrorRate < 0 || Number.isNaN(wanErrorRate)) wanErrorRate = 0;

      return {
        wanDs, wanUs, wanErrorRate,
      };
    } catch (error) {
      this.error(error);
      return {};
    }
  }

  parseUptime(uptime) {
    if (!uptime) return null;
    const d = Math.floor(uptime / (3600 * 24));
    const h = Math.floor((uptime % (3600 * 24)) / 3600);
    const m = Math.floor((uptime % 3600) / 60);
    return `${d}d ${h}h ${m}m`;
  }

  /** @returns {object} The roles in the settings: detected, or chosen by the user. */
  getRoles() {
    const settings = this.getSettings();
    return Object.fromEntries(ROLE_KEYS.map((key) => [key, !!settings[key]]));
  }

  /**
   * A role in the settings only follows the router when the detected role changes, so a choice of the user stays.
   * @returns {Promise<boolean>} True if a role changed, which needs other capabilities.
   */
  async updateSysInfo(sysInfo) {
    const current = this.getSettings();
    const changed = {};
    for (const key of SYS_INFO_KEYS) {
      const value = key === 'name' ? sysInfo.hostname : sysInfo[key];
      if (value && String(value) !== current[key]) changed[key] = String(value);
    }
    const detected = Object.fromEntries(ROLE_KEYS.map((key) => [key, !!sysInfo[key]]));
    const lastDetected = this.getStoreValue('detectedRoles') || {};
    const newlyDetected = ROLE_KEYS.filter((key) => detected[key] !== lastDetected[key]);
    const roles = newlyDetected.filter((key) => detected[key] !== !!current[key]);
    for (const key of roles) changed[key] = detected[key];
    if (Object.keys(changed).length > 0) {
      this.log(`${this.getName()} updating sysInfo`, changed);
      await this.setSettings(changed);
    }
    if (newlyDetected.length > 0) await this.setStoreValue('detectedRoles', detected);
    return roles.length > 0;
  }

  async updateHomeyDeviceState(routerInfo) {
    try {
      const now = routerInfo.timestamp;
      const currentStat = {
        timestamp: routerInfo.timestamp,
        wan: { stats: routerInfo.wan?.stats, interface: routerInfo.wan?.interface },
      };
      this.routerStatsHistory.push(currentStat);

      let oldStat = null;
      for (let i = this.routerStatsHistory.length - 2; i >= 0; i--) {
        const stat = this.routerStatsHistory[i];
        if (now - stat.timestamp >= 30000) {
          oldStat = stat;
          break;
        }
      }

      if (!oldStat && this.routerStatsHistory.length > 1) {
        oldStat = this.routerStatsHistory[0];
      }

      this.routerStatsHistory = this.routerStatsHistory.filter(({ timestamp }) => timestamp <= now && now - timestamp < 60000);

      if (routerInfo.wifi) {
        const interfaces = [];
        const radios = [];
        for (const radio of routerInfo.wifi) {
          let band = radio.band || 'Unknown';
          if (radio.frequency) {
            if (radio.frequency < 3000) band = '2.4GHz';
            else if (radio.frequency < 5925) band = '5GHz';
            else band = '6GHz';
          }
          radios.push({
            name: radio.radio,
            description: band,
          });
          if (radio.interfaces) {
            for (const iface of radio.interfaces) {
              if (iface.ssid) {
                interfaces.push({
                  name: `${iface.ssid} (${band})`,
                  ssid: iface.ssid,
                  device: radio.radio,
                  band,
                });
              }
            }
          }
        }
        this.wifiInterfaces = interfaces.sort((a, b) => a.name.localeCompare(b.name));
        this.wifiRadios = radios.sort((a, b) => a.name.localeCompare(b.name));
      }

      const commonStates = {
        uptime: this.parseUptime(routerInfo?.uptime),
        measure_temperature: routerInfo?.temperature || null,
        measure_cpu_utilization: routerInfo?.cpuUsage || 0,
        measure_cpu_scaling: routerInfo?.cpuScaling ?? null,
        measure_mem_utilization: routerInfo?.memory?.usage || 0,
      };
      const dhcpStates = {
        measure_attached_devices: routerInfo.totalClientCount ?? null,
      };
      const speeds = this.calculateSpeed(routerInfo, oldStat);
      // undefined keeps the last value until there is a measurement
      const noSpeed = routerInfo?.wan?.up ? undefined : 0;
      const routerStates = {
        alarm_connectivity: !routerInfo?.wan?.up,
        measure_download_speed: speeds.wanDs ?? noSpeed,
        measure_upload_speed: speeds.wanUs ?? noSpeed,
        measure_packet_errors: speeds.wanErrorRate ?? noSpeed,
      };
      const wifiStates = (suffix, min, max) => {
        // A tri-band router has two radios in one band
        const radios = routerInfo.wifi.filter((wifi) => wifi.frequency >= min && wifi.frequency < max);
        const inUse = radios.filter((radio) => radio.clientCount > 0);
        const average = (key) => {
          const values = (inUse.length > 0 ? inUse : radios).map((radio) => radio[key]).filter((value) => typeof value === 'number');
          return values.length > 0 ? Math.round(values.reduce((sum, value) => sum + value, 0) / values.length) : null;
        };
        return {
          [`measure_attached_devices.wifi_${suffix}`]: radios.reduce((sum, radio) => sum + (radio.clientCount || 0), 0),
          [`measure_data_rate.${suffix}`]: (average('bitrate') || 0) / 1000,
          [`measure_signal_strength.tx_${suffix}`]: average('txPower'),
          [`measure_signal_strength.noise_${suffix}`]: average('noise'),
          [`measure_signal_strength.snr_${suffix}`]: average('snr'),
        };
      };
      const capabilityStates = {
        ...commonStates,
        ...dhcpStates,
        ...routerStates,
        ...wifiStates('2_4', 2400, 2500),
        ...wifiStates('5', 5000, 5925),
        ...wifiStates('6', 5925, 7200),
      };
      Object.entries(capabilityStates).forEach((entry) => {
        this.setCapability(entry[0], entry[1]).catch(this.error);
      });
    } catch (error) {
      this.error(error);
    }
  }

  async runCommand(description, command) {
    this.log(`${this.getName()} ${description}`);
    try {
      if (!this.router) throw Object.assign(Error('Router not ready'), { code: 'connectionError' });
      await command(this.router);
      return true;
    } catch (error) {
      this.error(description, error);
      throw Error(this.driver.translateError(error));
    }
  }

  async deviceIsOnline(args) {
    if (!this.knownDevices) throw Error(this.homey.__('errors.connectionError'));
    return !!this.knownDevices[args.mac?.name || args.mac]?.connected;
  }

  async reboot(args, source) {
    return this.runCommand(`reboot by ${source}`, (router) => router.reboot());
  }

  async wol(args, source) {
    const mac = args.mac?.name || args.mac;
    return this.runCommand(`WOL to ${mac} by ${source}`, (router) => router.wakeOnLan(mac, args.password));
  }

  async getTrafficStats(args, source) {
    return this.runCommand(`refresh traffic by ${source}`, async (router) => {
      router.forceTrafficRefresh();
      this.doPoll().catch(this.error);
    });
  }

  async setWifi(args, source) {
    const ssid = args.ssid?.ssid || args.ssid?.name || args.ssid;
    const radio = args.ssid?.device || null;
    const enabled = args.enabled === 'on' || args.enabled === true;
    return this.runCommand(`setWifi ${ssid} ${radio || ''} to ${enabled} by ${source}`, (router) => router.setWifiState(ssid, enabled, radio));
  }

  async setRadio(args, source) {
    const radio = args.radio?.name || args.radio;
    const enabled = args.enabled === 'on' || args.enabled === true;
    return this.runCommand(`setRadio ${radio} to ${enabled} by ${source}`, (router) => router.setRadioState(radio, enabled));
  }

  /** @param {object} args - mac (one or more), state ('block' or 'allow') and blockType ('wan', 'lan' or 'all'). */
  async setDevice(args, source) {
    const macs = [args.mac].flat().map((mac) => mac?.name || mac);
    const { state, blockType } = args;
    return this.runCommand(`setDevice ${macs.join()} to ${state} (${blockType || 'wan'}) by ${source}`, async (router) => {
      await router.setDevice(macs, state, blockType);
      this.driver.updateBlockedMacs(this.getData().id, macs, state, blockType);
    });
  }

  async handleFlowCondition({ condition, args }) {
    if (this[condition]) return this[condition](args, 'flow');
    throw Error('condition not found');
  }

  async handleFlowAction({ action, args }) {
    if (this[action]) return this[action](args, 'flow');
    throw Error('action not found');
  }

  registerListeners() {
    if (this.onKnownDevicesChanged) return;
    this.onKnownDevicesChanged = (knownDevices) => {
      this.knownDevices = Object.fromEntries(knownDevices.map((d) => [d.mac, d]));
      this.macs = knownDevices.map((d) => d.mac).sort().join();
      this.presence = knownDevices.map((d) => `${d.mac}${d.connected}`).sort().join();
    };
    this.driver.on('knownDevices', this.onKnownDevicesChanged);
    this.log(`${this.getName()} ready setting up listeners`);
  }

  async destroyListeners() {
    try {
      this.log('removing listeners', this.getName());
      if (this.router) await this.router.logout();
      if (this.onKnownDevicesChanged) {
        this.driver.removeListener('knownDevices', this.onKnownDevicesChanged);
        this.onKnownDevicesChanged = null;
      }
    } catch (error) {
      this.error(error);
    }
  }

}

module.exports = RouterDevice;
