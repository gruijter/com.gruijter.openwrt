'use strict';

const Homey = require('homey');

const capabilities = [
  'onoff',
  'onoff.block_wan',
  'onoff.block_lan',
  'device_connected',
  'active_online',
  'router_name',
  'name_in_router',
  'ip_address',
  'firewall_zone',
  'measure_connections',
  'measure_download_speed',
  'measure_upload_speed',
  'port',
  'measure_link_speed',
  'measure_signal_strength',
  'measure_signal_strength.snr',
  'measure_frequency.band',
  'measure_frequency.width',
  'measure_mcs_index',
];

module.exports = class MyDriver extends Homey.Driver {

  async onInit() {
    this.ds = {
      capabilities,
    };
    this.log(`${this.id} driver has been initialized`);
  }

  async onPairListDevices() {
    const routerDriver = this.homey.drivers.getDriver('router');
    if (!routerDriver) return [];

    const devices = routerDriver.knownDevices || [];

    return devices.map((device) => {
      const name = (device.name && device.name !== 'unknown') ? device.name : device.mac;
      return {
        name,
        data: { id: device.mac },
        capabilities,
        settings: {
          mac: device.mac,
          name: device.name,
          hasWifi: true,
        },
      };
    });
  }

};
