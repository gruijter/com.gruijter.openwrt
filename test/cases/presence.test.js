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
  router._execSsh = async (command) => {
    pings.push(command);
    return '';
  };
  const mac = 'aa:00:00:00:00:04';
  const polls = Array.from({ length: 10 }, () => {
    const online = list(router, [{
      mac, source: 'arp', interface: 'br-lan', arpState: 'STALE',
    }], [[mac, 'lan1']]).length === 1;
    advance(15);
    return online ? 1 : 0;
  });
  assert.strictEqual(polls.join(''), '1111100000');
  assert.ok(pings.length > 0 && pings.every((command) => command.startsWith('{ ping -c 1')));
});

test('ping check: only a device that answers itself stays online', async () => {
  const run = async (mac, answerMac) => {
    const router = new Router({ deviceCacheTTL: 300, pingCheck: true });
    router._execSsh = async () => `PONG 10.0.0.5\n10.0.0.50 dev br-lan lladdr ${mac} STALE\n10.0.0.5 dev br-lan lladdr ${answerMac} REACHABLE\n`;
    let online = 0;
    for (let i = 0; i < 12; i += 1) {
      online = list(router, [{
        mac, source: 'arp', interface: 'br-lan', arpState: 'STALE',
      }], [[mac, 'lan1']]).length;
      await new Promise((resolve) => {
        setImmediate(resolve);
      });
      advance(60);
    }
    return online;
  };
  assert.strictEqual(await run('aa:00:00:00:00:14', 'aa:00:00:00:00:14'), 1);
  assert.strictEqual(await run('aa:00:00:00:00:15', 'aa:00:00:00:00:99'), 0);
});

test('two addresses: the reachable one counts, then the leased one', () => {
  const parse = (...lines) => {
    const seen = new Map();
    const mac = 'aa:00:00:00:00:16';
    const leases = new Map([[mac, { name: 'tv', ip: '10.0.0.7' }]]);
    new Router({})._parseArpTable(lines.map(([ip, state]) => `${ip} dev br-lan lladdr ${mac} ${state}`).join('\n'), '', seen, leases, new Map());
    const { ip, arpState, name } = seen.get(mac);
    return [ip, arpState, name].join(' ');
  };
  assert.strictEqual(parse(['10.0.0.8', 'REACHABLE'], ['10.0.0.6', 'STALE']), '10.0.0.8 REACHABLE tv');
  assert.strictEqual(parse(['10.0.0.6', 'STALE'], ['10.0.0.8', 'REACHABLE']), '10.0.0.8 REACHABLE tv');
  assert.strictEqual(parse(['10.0.0.7', 'STALE'], ['10.0.0.8', 'STALE']), '10.0.0.7 STALE tv');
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

/** Polls the main router (with its own WiFi) and an access point; returns when connection and router change. */
const follow = (id, mac, seconds, state) => {
  const [ap, main] = [new Router({ deviceCacheTTL: 75 }), new Router({ deviceCacheTTL: 75 })];
  const wifi = (inactive = 0) => ({
    mac, source: 'iwinfo+arp', interface: 'wlan0', signal: -60, inactiveTime: inactive, arpState: 'REACHABLE',
  });
  const result = [];
  let last;
  for (let s = -30; s <= seconds; s += 15) {
    const { onAp, onMain, arpState } = state(s);
    const mainList = list(main, [onMain ? wifi() : {
      mac, source: 'arp', interface: 'br-lan', arpState,
    }], [[mac, onMain ? 'wlan0' : 'lan1']]);
    mainList.filter((d) => !d.wifi).forEach((d) => Object.assign(d, { connectedVia: 'shared-port' }));
    const apList = list(ap, onAp ? [{ ...wifi(), source: 'iwinfo' }] : [], []);
    Router.aggregateDevices({ routerId: `ap${id}`, routerName: 'ap' }, apList);
    const device = Router.aggregateDevices({ routerId: `main${id}`, routerName: 'main', isInternetRouter: true }, mainList).find((d) => d.mac === mac.toUpperCase());
    const text = device.connected ? `${device.connectedVia} ${device.routerName}` : 'offline';
    if (text !== last) result.push(`${s} ${text}`);
    last = text;
    advance(15);
  }
  advance(3600);
  return result;
};

test('roaming from the WiFi of the main router to an access point', () => {
  const state = (s) => ({ onMain: s < 0, onAp: s >= 0, arpState: 'REACHABLE' });
  assert.deepStrictEqual(follow(6, 'aa:00:00:00:00:06', 300, state), ['-30 wifi main', '15 wifi ap']);
});

test('main router only: WiFi to cable, a short WiFi drop and leaving', () => {
  const cable = (s) => ({ onMain: s < 0, arpState: 'REACHABLE' });
  assert.deepStrictEqual(follow(7, 'aa:00:00:00:00:07', 300, cable), ['-30 wifi main', '60 shared-port main']);
  const drop = (s) => ({ onMain: s < 0 || s >= 30, arpState: 'STALE' });
  assert.deepStrictEqual(follow(8, 'aa:00:00:00:00:08', 120, drop), ['-30 wifi main']);
  const leaves = (s) => ({ onMain: s < 0, arpState: s < 30 ? 'REACHABLE' : 'STALE' });
  assert.deepStrictEqual(follow(9, 'aa:00:00:00:00:09', 300, leaves), ['-30 wifi main', '60 offline']);
});

/** Seconds after the last WiFi contact at which a device that the access point keeps listing for 300 s goes offline. */
const offlineAfterContact = (mac, { ttl, pingCheck = true, arpState }) => {
  const router = new Router({ deviceCacheTTL: 75, pingCheck });
  router._execSsh = async () => '';
  Router.setDeviceTTL(mac, ttl);
  for (let s = 0; s <= 900; s += 15) {
    const online = list(router, s <= 300 ? [{
      mac, source: 'iwinfo+arp', interface: 'wlan0', inactiveTime: s * 1000, arpState,
    }] : [], []).length === 1;
    if (!online) return s;
    advance(15);
  }
  return null;
};

test('a tracked device goes offline after its last WiFi contact, not after the access point drops it', () => {
  assert.strictEqual(offlineAfterContact('aa:00:00:00:00:20', { ttl: 120, arpState: 'STALE' }), 120);
  assert.strictEqual(offlineAfterContact('aa:00:00:00:00:21', { arpState: 'STALE' }), 375, 'not tracked');
  assert.strictEqual(offlineAfterContact('aa:00:00:00:00:22', { ttl: 120, pingCheck: false, arpState: 'STALE' }), 420, 'no ping check');
  assert.strictEqual(offlineAfterContact('aa:00:00:00:00:23', { ttl: 120, arpState: 'REACHABLE' }), 420, 'moved to a cable');
});

test('a sleeping tracked device is pinged and stays online', () => {
  const mac = 'aa:00:00:00:00:24';
  const router = new Router({ deviceCacheTTL: 75, pingCheck: true });
  const pings = [];
  router._execSsh = async (command) => {
    pings.push(command);
    return '';
  };
  Router.setDeviceTTL(mac, 120);
  for (let s = 0; s <= 900; s += 15) {
    const online = list(router, [{
      mac, source: 'iwinfo+arp', interface: 'wlan0', inactiveTime: (s % 105) * 1000, arpState: 'STALE',
    }], []).length;
    assert.strictEqual(online, 1, `offline at ${s} s`);
    advance(15);
  }
  assert.ok(pings.length > 0);
});

const settle = () => new Promise((resolve) => {
  setImmediate(resolve);
});

/** Polls an access point that lists a silent phone for 300 s; `answers` tells if it answers a ping at a time. */
const onAccessPoint = async (mac, { ip, answers }) => {
  const router = new Router({ deviceCacheTTL: 75, pingCheck: true });
  let pings = 0;
  let time = 0;
  router._execSsh = async () => {
    pings += 1;
    return answers(time) ? `PONG ${ip}\n${ip} dev br-lan lladdr ${mac} REACHABLE\n` : '';
  };
  Router.setDeviceTTL(mac, 120);
  if (ip) {
    Router.aggregateDevices({ routerId: `main ${mac}`, routerName: 'main' }, [{
      mac: mac.toUpperCase(), ip, name: 'phone', connectedVia: 'shared-port', lastSeen: Date.now(),
    }]);
  }
  let offlineAt = null;
  for (time = 0; time <= 600 && offlineAt === null; time += 15) {
    const entries = time <= 300 ? [{
      mac, ip: 'unknown', source: 'iwinfo', interface: 'wlan0', inactiveTime: time * 1000,
    }] : [];
    if (list(router, entries, []).length === 0) offlineAt = time;
    await settle();
    advance(15);
  }
  advance(3600);
  return { offlineAt, pings };
};

test('access point: a sleeping phone stays online if its address is unknown', async () => {
  assert.deepStrictEqual(await onAccessPoint('aa:00:00:00:00:30', { answers: () => false }), { offlineAt: 420, pings: 0 });
});

test('access point: a phone is pinged at the address that the main router knows', async () => {
  const run = async (mac, answers) => (await onAccessPoint(mac, { ip: '10.0.0.31', answers })).offlineAt;
  assert.strictEqual(await run('aa:00:00:00:00:31', () => true), 420, 'asleep, listed until 300 s');
  assert.strictEqual(await run('aa:00:00:00:00:32', (s) => s < 60), 165, 'left after the last answer at 45 s');
  assert.strictEqual(await run('aa:00:00:00:00:33', () => false), 420, 'never answers a ping');
});

test('ping check: a quiet device is pinged before a short "offline after" has passed', async () => {
  for (const [index, phase] of [0, 5, 14].entries()) {
    const mac = `aa:00:00:00:00:4${index}`;
    const router = new Router({ deviceCacheTTL: 75, pingCheck: true });
    let answeredAt = -phase;
    let s = 0;
    router._execSsh = async () => {
      answeredAt = s;
      return `PONG 10.0.0.5\n10.0.0.5 dev br-lan lladdr ${mac} REACHABLE\n`;
    };
    Router.setDeviceTTL(mac, 30);
    for (; s <= 300; s += 15) {
      const online = list(router, [{
        mac, source: 'iwinfo+arp', interface: 'wlan0', inactiveTime: (s - answeredAt) * 1000, arpState: 'STALE',
      }], []).length;
      assert.strictEqual(online, 1, `phase ${phase}: offline at ${s} s`);
      await settle();
      advance(15);
    }
  }
});
