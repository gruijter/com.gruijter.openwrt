'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { Router, advance } = require('../helpers');

const list = (router, entries, fdb) => router._updateDeviceCacheAndBuildList(
  new Map(entries.map((entry) => [entry.mac, { ip: '10.0.0.5', name: 'x', ...entry }])),
  Date.now(), new Map([['wlan0', 'net']]), new Map([['wlan0', 5180]]), new Map(fdb), ['wlan0'],
);

/** Presence changes of a device that leaves the WiFi of an access point at 0 s, as seen by an access point and the main router. */
const changes = (id, mac, mainRouter) => {
  const [ap, main] = [new Router({ deviceCacheTTL: 120 }), new Router({ deviceCacheTTL: 120 })];
  const result = [];
  for (let s = -60; s <= 600; s += 15) {
    const onWifi = s <= 0;
    const apList = list(ap, onWifi ? [{
      mac, source: 'iwinfo', interface: 'wlan0', signal: -50,
    }] : [], onWifi ? [[mac, 'wlan0']] : []);
    const { state, inBridge } = mainRouter(s);
    const mainList = list(main, [{
      mac, source: 'arp', interface: 'br-lan', arpState: state,
    }], inBridge ? [[mac, 'lan1']] : []);
    if (inBridge) mainList.forEach((device) => Object.assign(device, { connectedVia: 'shared-port' }));
    Router.aggregateDevices({ routerId: `ap${id}`, routerName: 'ap' }, apList);
    const device = Router.aggregateDevices({ routerId: `main${id}`, routerName: 'main', isInternetRouter: true }, mainList)
      .find((d) => d.mac === mac.toUpperCase());
    if (result.at(-1)?.connected !== device.connected) result.push({ s, connected: device.connected });
    advance(15);
  }
  advance(3600);
  return result.map(({ s, connected }) => `${s} ${connected ? 'on' : 'off'}`);
};

test('WiFi to cable stays online', () => {
  assert.deepStrictEqual(changes(1, 'aa:00:00:00:00:01', () => ({ state: 'REACHABLE', inBridge: true })), ['-60 on']);
});

test('a device that left goes offline once and does not come back', () => {
  assert.deepStrictEqual(changes(2, 'aa:00:00:00:00:02', (s) => ({ state: s <= 45 ? 'REACHABLE' : 'STALE', inBridge: s <= 300 })), ['-60 on', '120 off']);
});

test('a device that returns on a cable comes online', () => {
  const away = (s) => s > 45 && s < 400;
  assert.deepStrictEqual(changes(3, 'aa:00:00:00:00:03', (s) => ({ state: away(s) ? 'STALE' : 'REACHABLE', inBridge: s <= 300 || s >= 400 })), ['-60 on', '120 off', '405 on']);
});

test('ping check: a quiet wired device counts at the first poll only', () => {
  const router = new Router({ deviceCacheTTL: 75, pingCheck: true });
  const pings = [];
  router._execSsh = async (command) => pings.push(command);
  const mac = 'aa:00:00:00:00:04';
  const polls = Array.from({ length: 10 }, () => {
    const online = list(router, [{
      mac, source: 'arp', interface: 'br-lan', arpState: 'STALE',
    }], [[mac, 'lan1']]).length === 1;
    advance(15);
    return online ? 1 : 0;
  });
  assert.strictEqual(polls.join(''), '1111100000');
  assert.ok(pings.length > 0 && pings.every((command) => command.startsWith('ping -c 1')));
});

test('offline after: per device, never shorter than two polls', () => {
  const mac = 'aa:00:00:00:00:05';
  const router = new Router({ deviceCacheTTL: 75 });
  router._execSsh = async () => '';
  const secondsOnline = (ttl) => {
    Router.setDeviceTTL(mac, ttl);
    list(router, [{ mac, source: 'arp', arpState: 'REACHABLE' }], []);
    let seconds = 0;
    while (list(router, [], []).length > 0) {
      advance(5);
      seconds += 5;
    }
    return seconds;
  };
  assert.deepStrictEqual([undefined, 200, 1].map(secondsOnline), [75, 200, 30]);
});
