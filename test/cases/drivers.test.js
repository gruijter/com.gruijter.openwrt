'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { advance } = require('../helpers');
const RouterDriver = require('../../drivers/router/driver');
const RouterDevice = require('../../drivers/router/device');
const TrackedDevice = require('../../drivers/device/device');
const migrateCapabilities = require('../../lib/migrateCapabilities');
const manifest = require('../../app.json');

const routerDevice = (id, settings = {}) => ({
  getData: () => ({ id }), getName: () => id, getSettings: () => ({ pollingInterval: 15, ...settings }), hasCapability: () => !!settings.isInternetRouter,
});

const createDriver = (routers, onFlow) => Object.assign(new RouterDriver(), {
  knownDevices: [],
  blockedMacs: new Map(),
  unnamedDevices: new Map(),
  reportedRouters: new Set(),
  getDevices: () => routers,
  emit: () => {},
  triggerFlow: (id, router, tokens) => onFlow(id.replace('trigger_device_', ''), router.getName(), tokens),
});

const newDeviceFlows = async (name, mac) => {
  const [ap, main] = [routerDevice('ap'), routerDevice('main', { isInternetRouter: true })];
  const flows = [];
  let seconds = 0;
  const driver = createDriver([ap, main], (id, router, tokens) => flows.push(`${seconds} ${id} ${tokens.name}`));
  const device = (deviceName, ip, wifi) => ({
    mac, name: deviceName, ip, connectedVia: wifi ? 'wifi' : 'shared-port', wifi, lastSeen: Date.now(),
  });
  for (let i = 0; i < 5; i += 1) {
    await driver.aggregateAttachedDevices(ap, {}, [device('unknown', 'unknown', { ssid: 'net' })]);
    advance(5);
    seconds += 5;
    await driver.aggregateAttachedDevices(main, {}, [device(name, '10.0.0.9')]);
    advance(10);
    seconds += 10;
  }
  advance(3600);
  return flows;
};

test('new device: flows wait for the name', async () => {
  assert.deepStrictEqual(await newDeviceFlows('laptop', 'AA:01'), ['5 new_detected laptop', '5 came_online laptop']);
});

test('new device without a name: flows after two polls', async () => {
  assert.deepStrictEqual(await newDeviceFlows('unknown', 'AA:02'), ['30 new_detected unknown', '30 came_online unknown']);
});

test('roaming: one flow, on the main router, while the old access point still lists the client', async () => {
  const [ap1, ap2, main] = [routerDevice('ap1'), routerDevice('ap2'), routerDevice('main', { isInternetRouter: true })];
  const flows = [];
  const driver = createDriver([ap1, ap2, main], (id, router, tokens) => flows.push([id, router, tokens.previousRouterName, tokens.routerName].join(' ')));
  const client = (inactiveTime) => [{
    mac: 'AA:03', name: 'phone', ip: '10.0.0.8', connectedVia: 'wifi', wifi: { ssid: 'net', inactiveTime }, lastSeen: Date.now(),
  }];
  await driver.aggregateAttachedDevices(ap1, {}, client(100));
  for (let i = 1; i <= 5; i += 1) {
    advance(15);
    await driver.aggregateAttachedDevices(ap1, {}, client(i * 15000));
    await driver.aggregateAttachedDevices(ap2, {}, client(100));
    await driver.aggregateAttachedDevices(main, {}, []);
  }
  assert.deepStrictEqual(flows, ['new_detected main  ap1', 'came_online main  ap1', 'changed_ap main ap1 ap2']);
  advance(3600);
});

test('a client that stays associated with two access points does not jump', async () => {
  const [ap1, ap2, main] = [routerDevice('ap1'), routerDevice('ap2'), routerDevice('main', { isInternetRouter: true })];
  const flows = [];
  const driver = createDriver([ap1, ap2, main], (id) => flows.push(id));
  const client = (inactiveTime) => [{
    mac: 'AA:04', name: 'laptop', ip: '10.0.0.7', connectedVia: 'wifi', wifi: { ssid: 'net', inactiveTime }, lastSeen: Date.now(),
  }];
  for (const inactiveTime of [7760, 23050, 5340, 120, 9000, 0]) {
    await driver.aggregateAttachedDevices(ap1, {}, client(50));
    advance(14);
    await driver.aggregateAttachedDevices(ap2, {}, client(inactiveTime));
    advance(1);
  }
  assert.deepStrictEqual(flows, ['new_detected', 'came_online']);
  advance(3600);
});

test('no roaming flow while the previous access point has not reported since the start', async () => {
  const [ap1, ap2] = [routerDevice('ap1'), routerDevice('ap2', { isInternetRouter: true })];
  const flows = [];
  const driver = createDriver([ap1, ap2], (id) => flows.push(id));
  const client = {
    mac: 'AA:05', name: 'laptop', ip: '10.0.0.6', connectedVia: 'wifi', wifi: { ssid: 'net' }, lastSeen: Date.now(),
  };
  driver.knownDevices = [{ ...client, connected: true, routerId: 'ap1' }];
  await driver.aggregateAttachedDevices(ap2, {}, [client]);
  assert.deepStrictEqual(flows, []);
  advance(3600);
});

test('packages are only installed if the user allows it, on a router that needs them', async () => {
  const run = async (installPackages, detected, roles = detected) => {
    const installed = [];
    const store = {};
    await Object.assign(new RouterDevice(), {
      log: () => {},
      error: () => {},
      getName: () => 'test',
      getSettings: () => ({ installPackages, ...roles }),
      getStoreValue: (key) => store[key],
      setStoreValue: async (key, value) => {
        store[key] = value;
      },
      router: { installPackage: async (name) => installed.push(name) },
    }).installPackages(detected);
    return installed;
  };
  const main = { isInternetRouter: true, isDhcpServer: true };
  const accessPoint = { isInternetRouter: false, isDhcpServer: false };
  assert.deepStrictEqual(await run(undefined, main), []);
  assert.deepStrictEqual(await run(true, main), ['nlbwmon', 'etherwake']);
  assert.deepStrictEqual(await run(true, { ...main, isNlbwmonInstalled: true, etherWakePath: '/usr/bin/etherwake' }), []);
  assert.deepStrictEqual(await run(true, accessPoint), []);
  assert.deepStrictEqual(await run(true, accessPoint, main), []);
  assert.deepStrictEqual(await run(true, main, accessPoint), []);
});

test('migration removes only surplus tiles and keeps values', async () => {
  const run = async (from, to) => {
    const values = new Map(from.map((cap) => [cap, `value ${cap}`]));
    const removed = [];
    await migrateCapabilities({
      homey: { setTimeout: (callback) => setImmediate(callback) },
      log: () => {},
      error: () => {},
      getName: () => 'test',
      getCapabilities: () => [...values.keys()],
      getCapabilityValue: (cap) => values.get(cap),
      setCapabilityValue: async (cap, value) => values.set(cap, value),
      addCapability: async (cap) => values.set(cap, null),
      removeCapability: async (cap) => {
        removed.push(cap);
        values.delete(cap);
      },
    }, to);
    assert.deepStrictEqual([...values.keys()], to);
    return { removed, values };
  };
  assert.deepStrictEqual((await run(['a', 'protocol', 'b'], ['a', 'b'])).removed, ['protocol']);
  assert.deepStrictEqual((await run(['a', 'b'], ['a', 'b'])).removed, []);
  const { removed, values } = await run(['a', 'c'], ['a', 'b', 'c']);
  assert.deepStrictEqual(removed, ['c']);
  assert.strictEqual(values.get('c'), 'value c');
});

test('router tiles follow the roles and have a title', () => {
  const tiles = (info) => new RouterDriver().getCapabilityList(info);
  assert.ok(!tiles({ isAp: true }).some((cap) => cap.endsWith('_6') || cap === 'alarm_connectivity'));
  const all = tiles({
    isAp: true, isDhcpServer: true, isInternetRouter: true, has6GHz: true, supportsCpuScaling: true,
  });
  assert.ok(all.includes('alarm_connectivity') && all.some((cap) => cap.endsWith('_6')));
  assert.ok(tiles({ isInternetRouter: true }).includes('measure_attached_devices'));
  const { capabilitiesOptions } = manifest.drivers.find(({ id }) => id === 'router');
  assert.deepStrictEqual(all.filter((cap) => cap.includes('.') && !capabilitiesOptions[cap]?.title), []);
});

test('router speed is in Mbit/s, without a spike after a WAN failover', () => {
  const calculate = (newWan, oldWan) => new RouterDevice().calculateSpeed(
    { timestamp: 10000, wan: { interface: 'wan', stats: newWan } }, { timestamp: 0, wan: { interface: 'wan', stats: { rxBytes: 0, txBytes: 0 }, ...oldWan } },
  );
  assert.strictEqual(calculate({ rxBytes: 12.5e6, txBytes: 0 }).wanDs, 10);
  assert.deepStrictEqual(calculate({ rxBytes: 12.5e6, txBytes: 0 }, { interface: 'wwan' }), {});
});

test('changing settings does not log the password', async () => {
  const lines = [];
  const device = Object.assign(new RouterDevice(), {
    log: (...args) => lines.push(args), error: () => {}, getName: () => 'test', restartDevice: async () => {}, homey: { __: (key) => key },
  });
  await device.onSettings({ oldSettings: {}, newSettings: { password: 'secret' }, changedKeys: ['password'] });
  assert.ok(!JSON.stringify(lines).includes('secret'));
});

// Handled by the app itself, never shown to the user
const internalCodes = ['installFailed', 'wolFailed'];

test('every error code has a text in every language', () => {
  const read = (file) => fs.readFileSync(path.join(__dirname, '../..', file), 'utf8');
  const codes = [...read('lib/openwrt.js').matchAll(/routerError\('(\w+)'/g)].map((match) => match[1]).filter((code) => !internalCodes.includes(code));
  const languages = Object.keys(manifest.name);
  assert.ok(codes.length > 5);
  for (const language of languages) {
    const { errors } = JSON.parse(read(`locales/${language}.json`));
    for (const code of codes) assert.ok(errors[code], `${language}: ${code}`);
  }
});

test('every text is translated into every language', () => {
  const languages = Object.keys(manifest.description).sort();
  const missing = [];
  const walk = (value, name) => {
    if (!value || typeof value !== 'object') return;
    // Only `en`: a unit or name that is the same everywhere
    if (typeof value.en === 'string' && Object.keys(value).length > 1) {
      missing.push(...languages.filter((language) => typeof value[language] !== 'string').map((language) => `${name} ${language}`));
    }
    Object.entries(value).forEach(([key, child]) => walk(child, `${name}.${key}`));
  };
  walk(manifest, 'app');
  const keys = (language) => {
    const locale = JSON.parse(fs.readFileSync(path.join(__dirname, `../../locales/${language}.json`), 'utf8'));
    return Object.entries(locale).flatMap(([group, texts]) => Object.keys(texts).map((key) => `${group}.${key}`)).sort();
  };
  languages.forEach((language) => assert.deepStrictEqual(keys(language), keys('en'), language));
  assert.strictEqual(languages.length, 13);
  assert.deepStrictEqual(missing, []);
});

const PRIMARY = '02:00:00:00:00:01';
const ALIAS = '02:00:00:00:00:02';

const trackedDevice = ({ values = {}, settings = {}, fail = false } = {}) => {
  const commands = [];
  const listeners = {};
  const router = {
    getData: () => ({ id: 'main' }),
    getName: () => 'main',
    getSettings: () => ({ isInternetRouter: true, isFirewall: true }),
    setDevice: async (args) => {
      if (fail) throw Error('failed');
      commands.push(args);
    },
  };
  const driver = Object.assign(new RouterDriver(), { getDevices: () => [router] });
  const device = Object.assign(new TrackedDevice(), {
    homey: { drivers: { getDriver: () => driver }, __: (key) => key, setTimeout: (callback) => callback() },
    log: () => {},
    error: (error) => {
      throw error;
    },
    getData: () => ({ id: PRIMARY }),
    getSettings: () => settings,
    hasCapability: () => true,
    getCapabilityValue: (cap) => values[cap],
    setCapabilityValue: async (cap, value) => {
      values[cap] = value;
    },
    registerCapabilityListener: (cap, listener) => {
      listeners[cap] = listener;
    },
  });
  device.registerCapabilityListeners();
  return {
    device, values, commands, listeners,
  };
};

test('block buttons follow the requested value, for all MAC addresses', async () => {
  const { values, commands, listeners } = trackedDevice({
    values: { 'onoff.block_wan': true }, settings: { alias1: ' 02-00-00-00-00-02 ', alias2: 'unknown' },
  });
  await listeners['onoff.block_wan'](true);
  await listeners['onoff.block_lan'](false);
  assert.deepStrictEqual(commands, [
    { mac: [PRIMARY, ALIAS], state: 'block', blockType: 'wan' },
    { mac: [PRIMARY, ALIAS], state: 'allow', blockType: 'lan' },
  ]);
  assert.deepStrictEqual(values, { 'onoff.block_wan': true, 'onoff.block_lan': false });
});

test('a block button returns to its state if the router fails', async () => {
  const { values, listeners } = trackedDevice({ values: { 'onoff.block_wan': false }, fail: true });
  await assert.rejects(listeners['onoff.block_wan'](true));
  assert.strictEqual(values['onoff.block_wan'], false);
});

test('switching presence does not fail and keeps the real state', async () => {
  const { values, listeners } = trackedDevice({ values: { device_connected: true, onoff: true } });
  await listeners.onoff(false);
  assert.strictEqual(values.onoff, true);
});

test('a device with two MAC addresses shows the values of the connected one', () => {
  const { device } = trackedDevice();
  const wifi = {
    mac: PRIMARY,
    connected: true,
    connectedVia: 'wifi',
    linkSpeed: 72,
    wifi: { signal: -50 },
    blockStatus: 'wan',
    lastSeen: 2,
    deviceTimestamp: 2,
    traffic: { rxBytes: 10, txBytes: 1, connections: { total: 3 } },
  };
  const cable = {
    mac: ALIAS, connected: false, linkSpeed: 1000, blockStatus: 'none', lastSeen: 1, deviceTimestamp: 9, traffic: { rxBytes: 5, txBytes: 1, connections: { total: 8 } },
  };
  const merged = device.mergeDeviceData([cable, wifi]);
  assert.deepStrictEqual([merged.mac, merged.connected, merged.linkSpeed, merged.wifi.signal, merged.deviceTimestamp], [PRIMARY, true, 72, -50, 2]);
  assert.deepStrictEqual(merged.traffic, { rxBytes: 15, txBytes: 2, connections: { total: 3 } });
  assert.strictEqual(merged.blockStatus, 'none');
  assert.strictEqual(device.mergeDeviceData([wifi, { ...cable, blockStatus: 'all' }]).blockStatus, 'wan');
  assert.strictEqual(device.mergeDeviceData([wifi, { ...cable, blockStatus: undefined }]).blockStatus, undefined);
});

test('device speed: no jump after a forced refresh or when the clock goes back', async () => {
  const { device, values } = trackedDevice();
  const poll = async (seconds, rxBytes) => {
    await device.updateHomeyDeviceState({ connected: true, deviceTimestamp: 1e9 + seconds * 1000, traffic: { rxBytes, txBytes: 0 } });
    return values.measure_download_speed;
  };
  await poll(0, 0);
  assert.strictEqual(await poll(30, 30e6), 8);
  assert.strictEqual(await poll(35, 30e6), 8);
  assert.strictEqual(await poll(36, 60e6), 8);
  assert.strictEqual(await poll(60, 60e6), 8);
  assert.strictEqual(await poll(90, 60e6), 8);
  assert.strictEqual(await poll(-3600, 60e6), 8);
  assert.strictEqual(await poll(-3570, 90e6), 8);
  assert.strictEqual(await poll(-3540, 90e6), 8);
  assert.strictEqual(await poll(-3510, 90e6), 0);
  assert.strictEqual(values.ip_address, null);
});

test('router tiles combine two radios in one band', async () => {
  const values = {};
  const device = Object.assign(new RouterDevice(), {
    log: () => {},
    error: (error) => {
      throw error;
    },
    routerStatsHistory: [],
    hasCapability: () => true,
    setCapabilityValue: async (cap, value) => {
      values[cap] = value;
    },
  });
  const radio = (frequency, clientCount, bitrate, noise) => ({
    radio: `radio${frequency}`, frequency, clientCount, bitrate, noise, interfaces: [],
  });
  await device.updateHomeyDeviceState({
    timestamp: 1000, totalClientCount: 0, wifi: [radio(5180, 3, 100000, -90), radio(5500, 12, 300000, -100), radio(2412, 0, 50000, -80)],
  });
  assert.deepStrictEqual(['measure_attached_devices.wifi_5', 'measure_data_rate.5', 'measure_signal_strength.noise_5'].map((cap) => values[cap]), [15, 200, -95]);
  assert.deepStrictEqual([values['measure_data_rate.2_4'], values.measure_attached_devices], [50, 0]);
});

test('block status comes from the router that blocks, and is kept until it has reported', async () => {
  const [ap, main] = [routerDevice('ap', { isFirewall: true }), routerDevice('main', { isInternetRouter: true, isFirewall: true })];
  const driver = createDriver([ap, main], () => {});
  const client = () => [{
    mac: 'AA:00:00:00:00:10', name: 'tv', ip: '10.0.0.4', connectedVia: 'port', lastSeen: Date.now(),
  }];
  driver.knownDevices = [{ ...client()[0], connected: true, blockStatus: 'wan' }];
  const status = async (router, blockedMacs) => {
    await driver.aggregateAttachedDevices(router, { blockedMacs }, client());
    return driver.knownDevices.find(({ mac }) => mac === 'AA:00:00:00:00:10').blockStatus;
  };
  assert.strictEqual(await status(ap, new Map()), 'wan');
  assert.strictEqual(await status(main, new Map()), 'none');
  driver.updateBlockedMacs('main', ['AA:00:00:00:00:10'], 'block', 'all');
  assert.strictEqual(await status(ap, new Map()), 'all');
  driver.updateBlockedMacs('main', ['AA:00:00:00:00:10'], 'allow');
  assert.strictEqual(await status(ap, new Map()), 'lan');
  advance(3600);
});

test('after a start, the newest stored copy of a device counts', async () => {
  const stored = (lastSeen, connected) => ({ getStoreValue: async () => ({ x: { mac: 'AA:11', lastSeen, connected } }) });
  const start = async (...routers) => {
    const driver = Object.assign(new RouterDriver(), { getDevices: () => routers, log: () => {} });
    await driver.onInit();
    return driver.knownDevices.map(({ lastSeen, connected }) => `${lastSeen} ${connected}`);
  };
  assert.deepStrictEqual(await start(stored(200, false), stored(100, true)), ['200 false']);
  assert.deepStrictEqual(await start(stored(100, true), stored(200, false)), ['200 false']);
  assert.deepStrictEqual(await start(stored(100, false), stored(100, true)), ['100 false']);
});

test('device speed: no spike when a MAC address is added', async () => {
  const settings = {};
  const { device, values } = trackedDevice({ settings });
  const start = Date.now();
  const poll = async (seconds, rxPrimary, rxAlias) => {
    const known = (mac, rxBytes) => ({
      mac, connected: true, deviceTimestamp: start + seconds * 1000, traffic: { rxBytes, txBytes: 0 },
    });
    const found = device.findDevices([known(PRIMARY, rxPrimary), known(ALIAS, rxAlias)], device.getMonitoredMacs());
    await device.updateHomeyDeviceState(device.mergeDeviceData(found));
    return values.measure_download_speed;
  };
  await poll(0, 0, 2e9);
  assert.strictEqual(await poll(30, 30e6, 2e9), 8);
  settings.alias1 = ALIAS;
  assert.strictEqual(await poll(60, 60e6, 2e9), 8);
  assert.strictEqual(await poll(90, 75e6, 2.015e9), 8);
  assert.strictEqual(await poll(150, 75e6, 2.015e9), 0);
});

test('a role that the user changed stays until the router itself changes', async () => {
  const settings = { isAp: true, isDhcpServer: true };
  const store = {};
  const device = Object.assign(new RouterDevice(), {
    log: () => {},
    getName: () => 'test',
    getSettings: () => ({ ...settings }),
    setSettings: async (values) => Object.assign(settings, values),
    getStoreValue: (key) => store[key],
    setStoreValue: async (key, value) => {
      store[key] = value;
    },
  });
  const detected = { isAp: true, isDhcpServer: true };
  assert.strictEqual(await device.updateSysInfo(detected), false);
  settings.isAp = false;
  assert.strictEqual(await device.updateSysInfo(detected), false);
  assert.strictEqual(settings.isAp, false);
  const tiles = new RouterDriver().getCapabilityList({ ...detected, ...device.getRoles() });
  assert.ok(!tiles.some((cap) => cap.includes('wifi')) && tiles.includes('measure_attached_devices'));
  assert.strictEqual(await device.updateSysInfo({ ...detected, isDhcpServer: false }), true);
  assert.deepStrictEqual([settings.isAp, settings.isDhcpServer], [false, false]);
  assert.strictEqual(await device.updateSysInfo({ isAp: false }), false);
  assert.strictEqual(await device.updateSysInfo({ isAp: true }), true);
  assert.strictEqual(settings.isAp, true);
});

test('known devices are stored soon after a new device, later when one comes or goes', async () => {
  const device = Object.assign(new RouterDevice(), {
    log: () => {}, getName: () => 'test', driver: { on: () => {} }, setStoreValue: async () => {},
  });
  device.registerListeners();
  const minutes = (...known) => {
    device.onKnownDevicesChanged(known.map(([mac, connected]) => ({ mac, connected })));
    return device.getStoreInterval() / 60000;
  };
  assert.strictEqual(minutes(['A', true]), 1);
  await device.storeKnownDevices();
  assert.strictEqual(minutes(['A', true]), 15);
  assert.strictEqual(minutes(['A', false]), 5);
  assert.strictEqual(minutes(['A', false], ['B', true]), 1);
});

test('router speed keeps its value after a WAN failover, and is 0 while the WAN is down', async () => {
  const values = {};
  const device = Object.assign(new RouterDevice(), {
    log: () => {},
    error: (error) => {
      throw error;
    },
    routerStatsHistory: [],
    hasCapability: () => true,
    setCapabilityValue: async (cap, value) => {
      values[cap] = value;
    },
  });
  const poll = async (seconds, name, rxBytes, up = true) => {
    await device.updateHomeyDeviceState({
      timestamp: 1e9 + seconds * 1000, wifi: [], wan: { up, interface: name, stats: { rxBytes, txBytes: 0 } },
    });
    return values.measure_download_speed;
  };
  await poll(0, 'eth1', 0);
  await poll(15, 'eth1', 15e6);
  assert.strictEqual(await poll(30, 'eth1', 30e6), 8);
  assert.strictEqual(await poll(45, 'wwan0', 5e9), 8);
  assert.strictEqual(await poll(60, 'wwan0', 5e9 + 30e6), 8);
  assert.strictEqual(await poll(75, 'wwan0', 5e9 + 60e6), 16);
  assert.strictEqual(await poll(90, null, 0, false), 0);
});
