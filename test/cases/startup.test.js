'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { Router } = require('../helpers');

test('after a start, stored devices wait for all routers', () => {
  const device = (mac, extra) => ({
    mac, name: 'x', ip: '10.0.0.5', connectedVia: 'wifi', wifi: { ssid: 'net' }, lastSeen: Date.now(), ...extra,
  });
  const stored = { connected: true, routerId: 'one' };
  Router.setPersistentMacCache({ AA: device('AA', stored), BB: device('BB', stored) });
  const report = (routerId, devices) => Object.fromEntries(
    Router.aggregateDevices({ routerId, routerName: routerId }, devices, ['one', 'two']).map((d) => [d.mac, d.connected]),
  );
  assert.deepStrictEqual(report('one', []), { AA: true, BB: true });
  assert.deepStrictEqual(report('two', [device('AA')]), { AA: true, BB: false });
});
