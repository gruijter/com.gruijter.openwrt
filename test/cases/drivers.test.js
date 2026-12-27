'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { advance } = require('../helpers');
const RouterDriver = require('../../drivers/router/driver');
const RouterDevice = require('../../drivers/router/device');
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

test('packages are only installed if the user allows it', async () => {
  const run = async (installPackages) => {
    const installed = [];
    const store = {};
    await Object.assign(new RouterDevice(), {
      log: () => {},
      error: () => {},
      getName: () => 'test',
      getSettings: () => ({ installPackages }),
      getStoreValue: (key) => store[key],
      setStoreValue: async (key, value) => {
        store[key] = value;
      },
      router: { installPackage: async (name) => installed.push(name) },
    }).installPackages({ isInternetRouter: true, isDhcpServer: true });
    return installed;
  };
  assert.deepStrictEqual(await run(undefined), []);
  assert.deepStrictEqual(await run(true), ['luci-app-nlbwmon', 'etherwake']);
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
    log: (...args) => lines.push(args), error: () => {}, getName: () => 'test', restartDevice: async () => {},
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
