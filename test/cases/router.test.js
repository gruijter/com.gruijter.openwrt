'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { FakeRouter, advance } = require('../helpers');
const sections = require('../helpers/sections');

const MAC = '02:00:00:00:00:AA';

test('reads roles, addresses and tools', async () => {
  const info = await new FakeRouter(sections()).getStaticRouterInfo();
  assert.strictEqual(info.ip, '192.168.1.1');
  assert.strictEqual(info.uniqueId, '02:00:00:00:00:01');
  assert.strictEqual(info.etherWakePath, '/usr/bin/etherwake');
  assert.deepStrictEqual([info.isInternetRouter, info.isDhcpServer, info.isFirewall, info.isAp, info.isNlbwmonInstalled], [true, true, true, false, true]);
});

test('a poll returns the client with name, traffic, connections and block status', async () => {
  const { routerInfo, attachedDevices } = await new FakeRouter(sections()).getRouterStatus();
  assert.strictEqual(attachedDevices.length, 1);
  const [device] = attachedDevices;
  assert.deepStrictEqual([device.mac, device.name, device.ip, device.port], [MAC, 'laptop', '192.168.1.50', 'lan1']);
  assert.deepStrictEqual(device.traffic, { rxBytes: 1000, txBytes: 200, connections: { total: 10 } });
  assert.deepStrictEqual(routerInfo.blockedMacs.get('0200000000aa'), { wan: true, lan: false });
  assert.strictEqual(routerInfo.wan.up, true);
});

test('heavy data and traffic are not read at every poll', async () => {
  const router = new FakeRouter(sections());
  await router.getRouterStatus();
  const poll = async (seconds) => {
    advance(seconds);
    await router.getRouterStatus();
    const command = router.commands.at(-1);
    return ['NLBW', 'CONNTRACK', 'NET'].filter((name) => command.includes(`${name}"`));
  };
  assert.deepStrictEqual(await poll(15), []);
  assert.deepStrictEqual(await poll(15), ['NLBW']);
  assert.deepStrictEqual(await poll(31), ['NLBW', 'CONNTRACK', 'NET']);
  router.forceTrafficRefresh();
  assert.deepStrictEqual(await poll(1), ['NLBW']);
  assert.ok(!router.commands.some((command) => command.includes('nlbw -c commit')));
});

test('an incomplete response fails instead of reporting no devices', async () => {
  const router = new FakeRouter(sections());
  await router.getRouterStatus();
  router.cutAt = 'END';
  await assert.rejects(router.getRouterStatus(), { code: 'incompleteResponse' });
});

test('the internet role is kept while the WAN is down', async () => {
  const known = await new FakeRouter(sections(false), { isInternetRouter: true }).getStaticRouterInfo();
  assert.strictEqual(known.isInternetRouter, true);
  const unknown = await new FakeRouter(sections(false)).getStaticRouterInfo();
  assert.strictEqual(unknown.isInternetRouter, false);
});

test('blocking replaces old rules and drops connections, allowing only removes', async () => {
  const router = new FakeRouter(sections());
  await router.setDevice(MAC, 'block', 'wan');
  const block = router.commands.at(-1);
  assert.match(block, /delete firewall\.old/);
  assert.match(block, /name='Homey_block_wan_0200000000aa_src_lan_dest_wan'/);
  assert.match(block, /nf_conntrack/);
  await router.setDevice(MAC, 'allow', 'wan');
  const allow = router.commands.at(-1);
  assert.match(allow, /delete firewall\.old/);
  assert.doesNotMatch(allow, /add firewall rule|nf_conntrack/);
});

test('WAN choice: online first, then the name wan', () => {
  const router = new FakeRouter({});
  const route = [{ target: '0.0.0.0', mask: 0 }];
  const pick = (...list) => router._findWan({ interface: list }, ['wan', 'wwan']).interface;
  assert.strictEqual(pick({ interface: 'wan', up: false }, { interface: 'wwan', up: true, route }), 'wwan');
  assert.strictEqual(pick({ interface: 'wwan', up: true, route }, { interface: 'wan', up: true, route }), 'wan');
});

test('blocking several MAC addresses at once, only valid ones', async () => {
  const router = new FakeRouter(sections());
  await router.setDevice([MAC, '02-00-00-00-00-BB'], 'block', 'all');
  const block = router.commands.at(-1);
  assert.match(block, /src_mac='02:00:00:00:00:aa'/);
  assert.match(block, /Homey_block_lan_0200000000bb_src_lan_dest_10\.0\.0\.0_8/);
  assert.match(block, /\/02:00:00:00:00:aa\|02:00:00:00:00:bb\//);
  const sent = router.commands.length;
  for (const mac of ['', undefined, "02:00:00:00:00:aa'; reboot; '", [MAC, 'x'], []]) {
    await assert.rejects(router.setDevice(mac, 'block', 'wan'), { code: 'invalidMac' });
  }
  assert.strictEqual(router.commands.length, sent);
});

test('WAN block covers a renamed zone and a VPN zone', async () => {
  const zone = (name, network, masq) => ({
    '.type': 'zone', name, network, masq,
  });
  const block = async (...zones) => {
    const data = sections();
    data.UCI_FW = JSON.stringify({ values: { ...zones } });
    const router = new FakeRouter(data);
    await router.setDevice(MAC, 'block', 'wan');
    return [...router.commands.at(-1).matchAll(/name='Homey_block_wan_\w{12}_src_(\w+)_dest_(\w+)'/g)].map(([, src, dest]) => `${src}-${dest}`);
  };
  assert.deepStrictEqual(await block(zone('lan', ['lan']), zone('internet', 'wan wan6', '1')), ['lan-internet']);
  const vpn = await block(zone('lan', ['lan'], '1'), zone('wan', ['wan'], '1'), zone('vpn', ['wg0'], '1'));
  assert.ok(vpn.includes('lan-wan') && vpn.includes('lan-vpn') && !vpn.some((rule) => rule.endsWith('-lan')));
  await assert.rejects(block(zone('lan', ['lan'])), { code: 'commandFailed' });
});

test('a client whose address starts with that of the gateway is not the gateway', async () => {
  const data = sections();
  data.IP_ROUTE_DEF = 'default via 192.168.1.5 dev eth1';
  const { attachedDevices } = await new FakeRouter(data).getRouterStatus();
  assert.deepStrictEqual(attachedDevices.map(({ mac }) => mac), [MAC]);
});

test('traffic is timed with the clock of Homey', async () => {
  const { routerInfo, attachedDevices } = await new FakeRouter(sections()).getRouterStatus();
  assert.deepStrictEqual([routerInfo.timestamp, attachedDevices[0].deviceTimestamp], [Date.now(), Date.now()]);
});

test('a radio that is switched off stays in the lists', async () => {
  const data = sections();
  data.UCI_WIFI = JSON.stringify({
    values: {
      radio0: { '.type': 'wifi-device', band: '5g', disabled: '1' },
      ap0: {
        '.type': 'wifi-iface', device: 'radio0', mode: 'ap', ssid: 'home', network: 'lan',
      },
    },
  });
  const { routerInfo } = await new FakeRouter(data).getRouterStatus();
  assert.deepStrictEqual(routerInfo.wifi.map(({ radio, band, interfaces }) => [radio, band, interfaces[0].ssid, interfaces[0].disabled]), [['radio0', '5GHz', 'home', true]]);
});
