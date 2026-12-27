'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { Server, utils } = require('ssh2');
const { Router } = require('../helpers');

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
