'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Server, utils } = require('ssh2');
const { Router } = require('../helpers');
const RouterDriver = require('../../drivers/router/driver');
const RouterDevice = require('../../drivers/router/device');

const generate = (type, options) => utils.generateKeyPairSync(type, options);
const [ed25519, otherEd25519, rsa] = [generate('ed25519'), generate('ed25519'), generate('rsa', { bits: 2048 })];
const userKey = generate('ed25519');
const encryptedKey = generate('ed25519', { cipher: 'aes256-ctr', rounds: 4, passphrase: 'phrase' });

/** Runs `action(connect)` against a local server that accepts password 'secret' or the given public key. */
const withServer = async (hostKeys, publicKey, action) => {
  const passwords = [];
  const server = new Server({ hostKeys: hostKeys.map((key) => key.private) }, (client) => {
    client.on('error', () => {});
    client.on('session', (acceptSession) => acceptSession().on('exec', (acceptExec) => {
      const stream = acceptExec();
      stream.exit(0);
      stream.end();
    }));
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password') passwords.push(ctx.password);
      const allowed = publicKey && utils.parseKey(publicKey).getPublicSSH();
      if (ctx.method === 'password' && ctx.password === 'secret') ctx.accept();
      else if (ctx.method === 'publickey' && allowed && allowed.equals(ctx.key.data)) ctx.accept();
      else ctx.reject(['password', 'publickey']);
    });
  });
  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const connect = async (options) => {
    const router = new Router({ host: '127.0.0.1', sshPort: server.address().port, ...options });
    await router.login();
    await router.logout();
    return router.hostKey;
  };
  try {
    await action(connect, passwords);
  } finally {
    server.close();
  }
};

test('password login', () => withServer([ed25519], null, async (connect) => {
  assert.match(await connect({ password: 'secret' }), /^ssh-ed25519 \S+$/);
  await assert.rejects(connect({ password: 'wrong' }), { code: 'authFailed' });
}));

test('key login, also when the line breaks were lost', () => withServer([ed25519], userKey.public, async (connect) => {
  await connect({ privateKey: userKey.private });
  await connect({ privateKey: userKey.private.replace(/\s*\n/g, '') });
  await connect({ privateKey: userKey.private.replace(/\s*\n/g, ' ') });
  await assert.rejects(connect({ privateKey: otherEd25519.private }), { code: 'authFailed' });
  await assert.rejects(connect({ privateKey: 'nonsense' }), { code: 'invalidKey' });
}));

test('key with passphrase: the passphrase is never sent to the router', () => withServer([ed25519], encryptedKey.public, async (connect, passwords) => {
  await connect({ privateKey: encryptedKey.private, password: 'phrase' });
  await assert.rejects(connect({ privateKey: encryptedKey.private, password: 'wrong' }), { code: 'invalidKey' });
  await assert.rejects(connect({ privateKey: otherEd25519.private, password: 'phrase' }), { code: 'authFailed' });
  assert.deepStrictEqual(passwords, []);
}));

test('another router on the same address is refused before the password is sent', async () => {
  let hostKey;
  await withServer([ed25519], null, async (connect) => {
    hostKey = await connect({ password: 'secret' });
    await connect({ password: 'secret', hostKey });
  });
  await withServer([otherEd25519], null, async (connect, passwords) => {
    await assert.rejects(connect({ password: 'secret', hostKey }), { code: 'hostKeyChanged' });
    assert.deepStrictEqual(passwords, []);
    await connect({ password: 'secret', hostKey: '' });
  });
});

test('a router that gets an extra key type keeps its identity', async () => {
  let hostKey;
  await withServer([rsa], null, async (connect) => {
    hostKey = await connect({ password: 'secret' });
  });
  assert.match(hostKey, /^ssh-rsa /);
  await withServer([ed25519, rsa], null, (connect) => connect({ password: 'secret', hostKey }));
});

/** Runs `action(options, keysFile)` against a server that runs commands in a temporary home and reads the keys there, as Dropbear does. */
const withRouter = async (action, { acceptKeys = true } = {}) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'openwrt-'));
  const keysFile = path.join(home, '.ssh/authorized_keys');
  const isAllowed = (key) => acceptKeys && fs.existsSync(keysFile) && fs.readFileSync(keysFile, 'utf8').split('\n').filter(Boolean)
    .some((line) => utils.parseKey(line).getPublicSSH().equals(key));
  const server = new Server({ hostKeys: [ed25519.private] }, (client) => {
    client.on('error', () => {});
    client.on('session', (acceptSession) => acceptSession().on('exec', (acceptExec, reject, { command }) => {
      const stream = acceptExec();
      execFile('sh', ['-c', command], { env: { PATH: process.env.PATH, HOME: home } }, (error, stdout) => {
        stream.write(stdout);
        stream.exit(error ? 1 : 0);
        stream.end();
      });
    }));
    client.on('authentication', (ctx) => {
      if ((ctx.method === 'password' && ctx.password === 'secret') || (ctx.method === 'publickey' && isAllowed(ctx.key.data))) ctx.accept();
      else ctx.reject(['password', 'publickey']);
    });
  });
  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  try {
    await action({ host: '127.0.0.1', port: server.address().port }, keysFile);
  } finally {
    server.close();
    fs.rmSync(home, { recursive: true });
  }
};

const createDriver = (homeyId, devices = []) => Object.assign(new RouterDriver(), {
  homey: { cloud: { getHomeyId: async () => homeyId } }, getDevices: () => devices, log: () => {}, error: () => {},
});

// The temporary home is not a router: it has no system information to read
Router.prototype.getStaticRouterInfo = async () => ({ uniqueId: 'AA:AA:AA:AA:AA:AA' });

const readTags = (file) => fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((line) => line.split(' ').slice(2).join(' '));

test('a password is used once: the settings only get a key, other keys stay', () => withRouter(async (address, keysFile) => {
  fs.mkdirSync(path.dirname(keysFile), { mode: 0o700 });
  fs.writeFileSync(keysFile, `${userKey.public.trim()} me@laptop`);
  const login = async (driver, data, device) => {
    const { router, settings } = await driver.connect({ ...address, ...data }, device);
    await router.logout();
    return settings;
  };
  const device = (settings) => ({ getSettings: () => settings, getData: () => ({}) });

  const first = await login(createDriver('aaaaaaaaaaaaaaaa'), { username: '', password: 'secret' });
  assert.deepStrictEqual(Object.keys(first).sort(), ['host', 'privateKey', 'sshPort', 'username']);
  assert.ok(!JSON.stringify(first).includes('secret'));
  assert.strictEqual(first.username, 'root');

  const otherHomey = await login(createDriver('bbbbbbbbbbbbbbbb'), { password: 'secret' });
  const paired = device(first);
  const second = await login(createDriver('aaaaaaaaaaaaaaaa', [paired]), { password: 'secret' });
  const tags = [first, otherHomey, second].map(({ privateKey }) => Router.getKeyTag(privateKey));
  assert.deepStrictEqual(readTags(keysFile), ['me@laptop', ...tags]);

  const repaired = await login(createDriver('aaaaaaaaaaaaaaaa', [paired]), { password: 'secret' }, paired);
  assert.deepStrictEqual(readTags(keysFile), ['me@laptop', tags[1], Router.getKeyTag(repaired.privateKey)]);
  assert.deepStrictEqual(await login(createDriver('aaaaaaaaaaaaaaaa'), { privateKey: repaired.privateKey }), { ...repaired });
  await assert.rejects(login(createDriver('aaaaaaaaaaaaaaaa'), { password: 'wrong' }), { code: 'authFailed' });
}));

test('an own key is stored as it is, one with a passphrase is replaced by a key of the app', () => withRouter(async (address, keysFile) => {
  fs.mkdirSync(path.dirname(keysFile), { mode: 0o700 });
  fs.writeFileSync(keysFile, `${userKey.public.trim()}\n${encryptedKey.public.trim()}\n`);
  const connect = async (data) => {
    const { router, settings } = await createDriver('aaaaaaaaaaaaaaaa').connect({ ...address, ...data });
    await router.logout();
    return settings.privateKey;
  };
  assert.strictEqual(await connect({ privateKey: userKey.private }), userKey.private);
  assert.strictEqual(readTags(keysFile).length, 2);
  const key = await connect({ privateKey: encryptedKey.private, password: 'phrase' });
  assert.ok(Router.getKeyTag(key) && !Router.hasPassphrase(key));
  assert.strictEqual(readTags(keysFile).length, 3);
}));

test('a router that refuses keys gives an error and keeps no key', () => withRouter(async (address, keysFile) => {
  await assert.rejects(createDriver('aaaaaaaaaaaaaaaa').connect({ ...address, password: 'secret' }), { code: 'keyInstallFailed' });
  assert.deepStrictEqual(readTags(keysFile), []);
}, { acceptKeys: false }));

test('a repair erases the old password and restarts the device at once', async () => {
  const settings = { password: 'secret' };
  const store = { install_etherwake: { time: 1 } };
  let starts = 0;
  const device = Object.assign(new RouterDevice(), {
    log: () => {},
    error: () => {},
    homey: { setTimeout: () => {}, clearInterval: () => {} },
    getName: () => 'test',
    getSettings: () => settings,
    unsetStoreValue: async (key) => {
      delete store[key];
    },
    setSettings: async (values) => Object.assign(settings, values),
    setStoreValue: async (key, value) => {
      store[key] = value;
    },
    onInit: async () => {
      starts += 1;
    },
  });
  const waiting = device.restartDevice(60000);
  await new Promise((resolve) => {
    setImmediate(resolve);
  });
  await device.setLogin({ privateKey: 'key' }, 'identity');
  await waiting;
  assert.deepStrictEqual([settings, store, starts], [{ password: '', privateKey: 'key' }, { hostKey: 'identity' }, 1]);
});

test('a repair detects the roles again, unless the user does not want that', async () => {
  const repair = async (detectRoles) => {
    const detected = {
      isInternetRouter: false, isDhcpServer: false, isFirewall: false, isAp: true,
    };
    const settings = { ...detected, isDhcpServer: true };
    const store = { detectedRoles: detected };
    const device = Object.assign(new RouterDevice(), {
      log: () => {},
      getName: () => 'test',
      getSettings: () => settings,
      setSettings: async (values) => Object.assign(settings, values),
      getStoreValue: (key) => store[key],
      setStoreValue: async (key, value) => {
        store[key] = value;
      },
      unsetStoreValue: async (key) => {
        delete store[key];
      },
      restartDevice: async () => {},
    });
    await device.setLogin({}, 'identity', detectRoles);
    await device.updateSysInfo(detected);
    return settings.isDhcpServer;
  };
  assert.deepStrictEqual([await repair(true), await repair(false)], [false, true]);
});

test('a retry that fails after a repair does not make the device unavailable', async () => {
  const unavailable = [];
  const oldRun = {};
  const device = Object.assign(new RouterDevice(), {
    log: () => {},
    error: () => {},
    homey: { __: (key) => key },
    driver: { translateError: () => 'old error' },
    getSettings: () => ({}),
    getStoreValue: () => null,
    destroyListeners: async () => {},
    setUnavailable: async (text) => unavailable.push(text),
    restartDevice: async () => unavailable.push('restart'),
    router: {
      updateOptions: () => {},
      getStaticRouterInfo: () => new Promise((resolve, reject) => {
        oldRun.fail = () => reject(new Error('timeout'));
      }),
    },
  });
  const run = device.onInit();
  await new Promise((resolve) => {
    setImmediate(resolve);
  });
  device.initRun += 1;
  oldRun.fail();
  await run;
  assert.deepStrictEqual(unavailable, []);
});

test('a replaced key of the app is removed from the router, the same key and other keys stay', () => withRouter(async (address, keysFile) => {
  const login = async () => {
    const { router, settings } = await createDriver('aaaaaaaaaaaaaaaa').connect({ ...address, password: 'secret' });
    await router.logout();
    return settings;
  };
  const old = await login();
  fs.appendFileSync(keysFile, `${userKey.public.trim()} me@laptop\n`);
  let settings = old;
  const device = Object.assign(new RouterDevice(), {
    log: () => {}, error: () => {}, getStoreValue: () => '', getSettings: () => settings,
  });
  device.keepOldLogin(old);
  await device.removeOldKey();
  assert.strictEqual(readTags(keysFile).length, 2);
  device.keepOldLogin(old);
  settings = { ...old, privateKey: userKey.private };
  await device.removeOldKey();
  assert.deepStrictEqual(readTags(keysFile), ['me@laptop']);
}));

test('a key that the router does not know is refused, also when the router has no password', async () => {
  const server = new Server({ hostKeys: [ed25519.private] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => (ctx.method === 'none' ? ctx.accept() : ctx.reject(['publickey'])));
  });
  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  try {
    const router = new Router({ host: '127.0.0.1', sshPort: server.address().port, privateKey: userKey.private });
    await assert.rejects(router.login(), { code: 'authFailed' });
  } finally {
    server.close();
  }
});

test('a linked key file stays a link', () => withRouter(async (address, keysFile) => {
  const target = path.join(path.dirname(path.dirname(keysFile)), 'keys');
  fs.mkdirSync(path.dirname(keysFile), { mode: 0o700 });
  fs.writeFileSync(target, `${userKey.public.trim()} me@laptop\n`);
  fs.symlinkSync(target, keysFile);
  const { router, settings } = await createDriver('aaaaaaaaaaaaaaaa').connect({ ...address, password: 'secret' });
  assert.strictEqual(readTags(target).length, 2);
  await router.removeKeys(Router.getKeyTag(settings.privateKey));
  await router.logout();
  assert.ok(fs.lstatSync(keysFile).isSymbolicLink());
  assert.deepStrictEqual(readTags(target), ['me@laptop']);
}));

test('a repair refuses the address of another router before a key is installed', () => withRouter(async (address, keysFile) => {
  const createDevice = (id) => ({ getSettings: () => ({ id }), getData: () => ({ id }) });
  const [device, other] = [createDevice('BB:BB:BB:BB:BB:BB'), createDevice('AA:AA:AA:AA:AA:AA')];
  const data = { ...address, password: 'secret' };
  await assert.rejects(createDriver('aaaaaaaaaaaaaaaa', [device, other]).connect(data, device), { code: 'routerInUse' });
  assert.ok(!fs.existsSync(keysFile));
  const { router, routerInfo } = await createDriver('aaaaaaaaaaaaaaaa', [device]).connect(data, device);
  await router.logout();
  assert.strictEqual(routerInfo.uniqueId, 'AA:AA:AA:AA:AA:AA');
}));

test('a repair accepts the new identity of a router that was reset, and shows and saves the choice for packages', () => withRouter(async (address) => {
  const handlers = {};
  let identity;
  let saved = {};
  const device = {
    getSettings: () => saved,
    getData: () => ({}),
    getStoreValue: () => 'ssh-ed25519 old',
    setLogin: async (settings, hostKey) => {
      identity = hostKey;
      saved = settings;
    },
  };
  await createDriver('aaaaaaaaaaaaaaaa', [device]).onRepair({ setHandler: (name, handler) => Object.assign(handlers, { [name]: handler }) }, device);
  assert.deepStrictEqual(await handlers.pairSettings({ ...address, password: 'secret' }), { done: true });
  assert.match(identity, /^ssh-ed25519 (?!old)/);
  assert.strictEqual((await handlers.getSettings()).installPackages, false);
  await handlers.pairSettings({ ...address, password: 'secret', installPackages: true });
  assert.strictEqual((await handlers.getSettings()).installPackages, true);
}));

test('pair and repair use the same view, and no setting holds a password', () => {
  const read = (file) => fs.readFileSync(path.join(__dirname, '../../drivers/router', file), 'utf8');
  assert.strictEqual(read('pair/router_pair.html'), read('repair/router_repair.html'));
  assert.ok(!read('driver.settings.compose.json').includes('"id": "password"'));
});
