'use strict';

const json = JSON.stringify;

const dump = (wanUp = true) => json({
  interface: [
    {
      interface: 'lan', up: true, proto: 'static', device: 'br-lan', l3_device: 'br-lan', 'ipv4-address': [{ address: '192.168.1.1', mask: 24 }], route: [],
    },
    {
      interface: 'wwan',
      up: wanUp,
      proto: 'dhcp',
      device: 'eth1',
      l3_device: wanUp ? 'eth1' : undefined,
      'ipv4-address': wanUp ? [{ address: '203.0.113.5', mask: 24 }] : [],
      route: wanUp ? [{ target: '0.0.0.0', mask: 0, nexthop: '203.0.113.1' }] : [],
    },
  ],
});

const firewall = json({
  values: {
    z1: { '.type': 'zone', name: 'lan', network: ['lan'] },
    z2: {
      '.type': 'zone', name: 'wan', network: ['wwan'], masq: '1',
    },
    old: { '.type': 'rule', name: 'Homey_block_wan_0200000000aa_src_lan_dest_wan', enabled: '1' },
  },
});

/** Shell output of an OpenWrt 25.12 router with one wired client. The WAN is named `wwan`. */
module.exports = (wanUp = true) => ({
  FW_CONFIG: firewall,
  BOARD: json({
    kernel: '6.12.87', hostname: 'OpenWrt', model: 'Test', release: { version: '25.12.7', revision: 'r1' },
  }),
  UCI_NET: json({ values: { lan: { ipaddr: ['192.168.1.1/24'] } } }),
  IP_ROUTE_GET: '    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff',
  UCI_DHCP: json({ values: { lan: { '.type': 'dhcp' } } }),
  UCI_FW: firewall,
  FW_STATUS: 'active',
  NET_DUMP: dump(wanUp),
  NET: dump(wanUp),
  SYS_INFO: json({ memory: { total: 104857600 } }),
  SYS: json({ uptime: 100, localtime: 1700000000, memory: { total: 104857600, free: 52428800, available: 52428800 } }),
  TOOLS: 'nlbwmon\n/usr/bin/etherwake',
  NET_DEVS: 'br-lan|02:00:00:00:00:01||\nlan1|02:00:00:00:00:01|1000|full\neth1|02:00:00:00:00:02|1000|full',
  BR_PORTS: '/sys/class/net/br-lan/brif/lan1/port_no:0x1',
  BRIDGE_FDB: '02:00:00:00:00:aa dev lan1 master br-lan',
  IP_NEIGH: '192.168.1.50 dev br-lan lladdr 02:00:00:00:00:aa REACHABLE',
  ARP_NEIGH: '192.168.1.50 dev br-lan lladdr 02:00:00:00:00:aa REACHABLE\nfd00::50 dev br-lan lladdr 02:00:00:00:00:aa STALE',
  DHCP: '1700000000 02:00:00:00:00:aa 192.168.1.50 laptop *',
  CONNTRACK: '192.168.1.50 7\nfd00:0000:0000:0000:0000:0000:0000:0050 3\n192.168.1.99 5',
  NLBW: json({ columns: ['mac', 'conns', 'rx_bytes', 'rx_pkts', 'tx_bytes'], data: [['02:00:00:00:00:aa', 9, 1000, 1, 200]] }),
});
