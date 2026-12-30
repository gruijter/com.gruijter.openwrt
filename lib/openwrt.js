/*
Copyright 2026, Robin de Gruijter (gruijter@hotmail.com)

This file is part of com.gruijter.openwrt.

com.gruijter.openwrt is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

com.gruijter.openwrt is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with com.gruijter.openwrt.  If not, see <http://www.gnu.org/licenses/>.
*/

'use strict';

const os = require('os');
const https = require('https');
const http = require('http');
const crypto = require('crypto');
const { Client, utils } = require('ssh2');
const dns = require('dns').promises;
const net = require('net');
const dgram = require('dgram');

const SEP = '___SEP___';
const EXEC_TIMEOUT = 30 * 1000;
const INSTALL_TIMEOUT = 3 * 60 * 1000;
const HEAVY_INTERVAL = 60 * 1000;
// nlbwmon refreshes its counters every 30s, so reading more often is pointless
const TRAFFIC_INTERVAL = 29 * 1000;
const HOST_KEY_ALGOS = [
  'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa',
];
const ROAM_MARGIN = 30 * 1000;
const MAX_PINGS_PER_POLL = 15;
// The kernel keeps a departed device REACHABLE for up to 45s
const REACHABLE_MARGIN = 60 * 1000;

const NET_DEVS_CMD = '{ for d in /sys/class/net/*; do a=; s=; x=; read -r a < $d/address; read -r s < $d/speed; read -r x < $d/duplex; '
  + 'echo "${d##*/}|$a|$s|$x"; done; } 2>/dev/null'; // eslint-disable-line no-template-curly-in-string

/** Error with a code that the Homey drivers translate for the user. */
const routerError = (code, message) => Object.assign(new Error(message), { code });

// Password fields drop the line breaks of a pasted key
const normalizePrivateKey = (text) => {
  const match = text.match(/-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END \1-----/);
  if (!match || match[2].includes(':')) return text;
  const body = match[2].replace(/\s+/g, '').match(/.{1,64}/g) || [];
  return [`-----BEGIN ${match[1]}-----`, ...body, `-----END ${match[1]}-----`, ''].join('\n');
};

// Small builds of OpenWrt leave out ed25519
const KEY_TYPES = [['ed25519', {}], ['rsa', { bits: 2048 }]];
// Dropbear on OpenWrt reads the first one for root, the second for other users
const KEY_DIRS = ['/etc/dropbear', '~/.ssh'];
const KEY_TAG = 'homey-openwrt-';

const generateKeyPair = (type, options) => new Promise((resolve, reject) => {
  utils.generateKeyPair(type, options, (error, keys) => (error ? reject(error) : resolve(keys)));
});

const hostKeyId = (key) => `${key.toString('latin1', 4, 4 + key.readUInt32BE(0))} ${crypto.createHash('sha256').update(key).digest('base64')}`;

const parseJson = (text) => {
  try {
    return JSON.parse(text) || {};
  } catch (e) {
    return {};
  }
};

const isDefaultRoute = (route) => (route.target === '0.0.0.0' || route.target === '::') && Number(route.mask) === 0;

const TUNNEL_PROTOCOLS = ['wireguard', 'amneziawg', 'openvpn', 'tailscale', 'zerotier'];

/** A VPN runs over another WAN. OpenVPN usually has protocol 'none', so the device name counts too. */
const isTunnel = (iface) => TUNNEL_PROTOCOLS.includes(iface.proto) || /^(tun|tap|wg|tailscale|zt)/.test(iface.l3_device || iface.device || '');

const isOnline = (iface) => !!iface.up && (iface.route || []).some((r) => isDefaultRoute(r) || r.nexthop);

const normalizeIp = (ip) => {
  if (!ip.includes(':')) return ip;
  const [head, tail] = ip.toLowerCase().split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const fill = tail === undefined ? [] : Array(Math.max(0, 8 - left.length - right.length)).fill('0');
  return [...left, ...fill, ...right].map((g) => parseInt(g, 16).toString(16)).join(':');
};

const isKnownIp = (ip) => !!ip && ip !== 'unknown';

const MAC_REGEX = /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/;

// Most reliable first: a device can have an old address next to the current one
const ARP_STATES = ['REACHABLE', 'DELAY', 'PROBE', 'PERMANENT', 'STALE'];

const RADIO_BANDS = {
  '2g': '2.4GHz', '5g': '5GHz', '6g': '6GHz', '60g': '60GHz',
};

/** @returns {string|null} MAC address of an IP address in the output of `ip neigh`. */
const findNeighMac = (neighOutput, ip) => {
  const line = (neighOutput || '').split('\n').find((l) => l.startsWith(`${ip} `) && l.includes('lladdr'));
  return line?.match(/lladdr\s+(([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})/)?.[1].toUpperCase() || null;
};

const hostnameCache = new Map(); // ip -> { name, expires }

async function resolveHostnameCached(ip) {
  const cached = hostnameCache.get(ip);
  if (cached && cached.expires > Date.now()) return cached.name;
  // eslint-disable-next-line no-use-before-define
  const name = await resolveHostname(ip);
  hostnameCache.set(ip, { name, expires: Date.now() + (name ? 60 : 15) * 60 * 1000 });
  return name;
}

async function resolveHostname(ip, timeoutMs = 700) {
  try {
    const p = dns.reverse(ip).then((names) => (names && names[0] ? names[0].split('.')[0] : null)).catch(() => null);
    const t = new Promise((resolve) => { // eslint-disable-next-line homey-app/global-timers
      setTimeout(() => resolve(null), timeoutMs);
    });
    return await Promise.race([p, t]);
  } catch (_) {
    return null;
  }
}

class OpenWRTRouter {
  #host;
  #username;
  #password;
  #timeout;
  #deviceCache;
  #deviceCacheTTL;
  #sshConnection;
  #sshCommandQueue;
  #sshConnecting;
  #sshConfig;
  #cpuStatsCache;
  #staticRouterInfo;
  #supportsCpuScaling;
  #pingCheck;
  #cachedSections;
  #lastHeavyPoll;
  #lastTrafficPoll;
  #isInternetRouter;
  #luciInfo;
  #staticRefreshedAt;
  #staticStale;
  #hasPolled = false;
  #privateKey;
  #sshPort;
  #hostKey;

  static #multiRouterCache = {};
  static #persistentMacCache = {};
  static #knownDevices = [];
  static #lastMacCacheCleanup = Date.now();
  static #startupTime = Date.now();
  static #offlineTTLs = new Map(); // MAC -> seconds
  static #knownDeviceTTLs = new Map(); // MAC -> days

  /**
   * @param {object} options - host, username, password, sshPort, timeout (ms), deviceCacheTTL (s),
   * pingCheck, isInternetRouter (last known role, used while the WAN is down), privateKey (password is then its
   * passphrase) and hostKey (the known identity; empty accepts any).
   */
  constructor(options) {
    this.#host = options.host || '192.168.1.1';
    this.#username = options.username || 'root';
    this.#password = options.password || '';
    this.#timeout = options.timeout || 5000;

    this.#privateKey = options.privateKey || '';
    this.#hostKey = options.hostKey || '';
    this.#sshPort = options.sshPort || 22;
    this._setSshConfig();

    this.#deviceCache = new Map();
    this.#deviceCacheTTL = (typeof options.deviceCacheTTL === 'number') ? options.deviceCacheTTL : 60;
    this.#pingCheck = options.pingCheck === true;

    this.#sshConnection = null;
    this.#sshCommandQueue = Promise.resolve();
    this.#sshConnecting = null;
    this.#cpuStatsCache = null;
    this.#staticRouterInfo = null;
    this.#cachedSections = {};
    this.#supportsCpuScaling = null;
    this.#lastHeavyPoll = 0;
    this.#lastTrafficPoll = 0;
    this.#isInternetRouter = !!options.isInternetRouter;
    this.#luciInfo = null;
    this.#staticRefreshedAt = 0;
    this.#staticStale = false;
  }

  /** @param {object} options - Same as the constructor; reconnects when the login changed. */
  updateOptions(options) {
    let connectionParamsChanged = false;

    if (options.host && options.host !== this.#host) {
      this.#host = options.host;
      connectionParamsChanged = true;
    }
    if (options.username && options.username !== this.#username) {
      this.#username = options.username;
      connectionParamsChanged = true;
    }
    if (options.password !== undefined && options.password !== this.#password) {
      this.#password = options.password;
      connectionParamsChanged = true;
    }
    if (options.timeout && options.timeout !== this.#timeout) {
      this.#timeout = options.timeout;
      connectionParamsChanged = true;
    }

    if (options.sshPort && options.sshPort !== this.#sshPort) {
      this.#sshPort = options.sshPort;
      connectionParamsChanged = true;
    }
    if (options.privateKey !== undefined && options.privateKey !== this.#privateKey) {
      this.#privateKey = options.privateKey;
      connectionParamsChanged = true;
    }
    if (options.hostKey !== undefined) this.#hostKey = options.hostKey;

    if (typeof options.deviceCacheTTL === 'number') {
      this.#deviceCacheTTL = options.deviceCacheTTL;
    }

    if (options.pingCheck !== undefined) {
      this.#pingCheck = options.pingCheck;
    }

    if (options.isInternetRouter !== undefined) this.#isInternetRouter = !!options.isInternetRouter;

    if (connectionParamsChanged) {
      this._setSshConfig();

      if (this.#sshConnection || this.#sshConnecting) {
        this.logout().catch(() => { });
      }
    }
  }

  /**
   * Scans the local network.
   * @returns {Promise<Array<{ip, hostname, luciVersion, luciPort, sshPort}>>}
   */
  static async discover({
    timeout = 1500, concurrency = 100, silent = false, debug = false,
  } = {}) {
    const allFoundRouters = new Map();
    const checkedIps = new Set();

    const makeRpcCall = (ip, protocol, object = 'session', method = 'access', params = {}) => {
      return new Promise((resolve) => {
        const postData = JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'call',
          params: ['00000000000000000000000000000000', object, method, params],
        });
        const client = protocol === 'https' ? https : http;
        const options = {
          hostname: ip,
          path: '/ubus',
          method: 'POST',
          timeout,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(postData),
          },
          agent: protocol === 'https' ? new https.Agent({ rejectUnauthorized: false }) : undefined,
        };

        const req = client.request(options, (res) => {
          res.once('error', () => resolve(null));
          res.once('close', () => {
            if (!res.complete) resolve(null);
          });
          let rawData = '';
          res.on('data', (chunk) => {
            rawData += chunk;
          });
          res.on('end', () => {
            try {
              const json = JSON.parse(rawData);
              resolve(json.result ? (json.result[1] || json.result) : null);
            } catch (e) {
              resolve(null);
            }
          });
        }).on('error', (e) => {
          if (debug) console.log(`[discover] makeRpcCall to ${ip} (${protocol}) failed: ${e.message}`); // eslint-disable-line no-console
          resolve(null);
        });
        req.on('timeout', () => {
          req.destroy();
          resolve(null);
        });
        req.on('error', (e) => {
          resolve(null);
        }).write(postData);
        req.end(); // eslint-disable-line no-sequences
      });
    };

    const getHostnameFromLuci = async (ip) => {

      const parseTitleAndVersion = (html) => {
        const result = { hostname: null, luciVersion: null };

        const titleMatch = html.match(/<title>(.+)<\/title>/i);
        if (titleMatch && titleMatch[1]) {
          result.hostname = titleMatch[1].split(' - ')[0].trim() || null;
        }

        const versionMatch = html.match(/\/luci-static\/[^\s'"]+\?v=([^"']+)/);
        if (versionMatch && versionMatch[1]) {
          result.luciVersion = versionMatch[1];
        }

        return result.hostname ? result : null;
      };

      const tryProtocol = (protocol) => {
        return new Promise((resolve) => {
          const client = protocol === 'https' ? https : http;
          const options = {
            hostname: ip,
            path: '/',
            method: 'GET',
            timeout: 2000,
            agent: protocol === 'https' ? new https.Agent({ rejectUnauthorized: false }) : undefined,
          };

          const req = client.request(options, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
              let newUrl;
              try {
                newUrl = new URL(res.headers.location, `${protocol}://${ip}`);
              } catch (e) {
                resolve(null);
                return;
              }

              const newClient = newUrl.protocol === 'https:' ? https : http;
              newClient.get(newUrl, { agent: options.agent, rejectUnauthorized: false }, (res2) => {
                let rawData = '';
                res2.on('data', (chunk) => {
                  rawData += chunk;
                });
                res2.on('end', () => {
                  resolve(parseTitleAndVersion(rawData));
                });
              }).on('error', () => resolve(null));
              return;
            }

            res.once('error', () => resolve(null));
            res.once('close', () => {
              if (!res.complete) resolve(null);
            });
            let rawData = '';
            res.on('data', (chunk) => {
              rawData += chunk;
            });
            res.on('end', () => {
              const metaRefreshMatch = rawData.match(/<meta http-equiv="refresh".*?url=([^"]+)/i);

              if (metaRefreshMatch && metaRefreshMatch[1]) {
                const refreshUrl = metaRefreshMatch[1].replace(/&amp;/g, '&');
                let newUrl;
                try {
                  newUrl = new URL(refreshUrl, `${protocol}://${ip}`);
                } catch (e) {
                  resolve(null);
                  return;
                }

                const newClient = newUrl.protocol === 'https:' ? https : http;
                newClient.get(newUrl, { agent: options.agent, rejectUnauthorized: false }, (res2) => {
                  let rawData2 = '';
                  res2.on('data', (chunk) => {
                    rawData2 += chunk;
                  });
                  res2.on('end', () => {
                    resolve(parseTitleAndVersion(rawData2));
                  });
                }).on('error', () => resolve(null));
              } else {
                resolve(parseTitleAndVersion(rawData));
              }
            });
          });
          req.on('timeout', () => {
            req.destroy();
            resolve(null);
          });
          req.on('error', () => {
            req.destroy();
            resolve(null);
          });
          req.end();
        });
      };

      const resultHttps = await tryProtocol('https');
      if (resultHttps) {
        return { ...resultHttps, luciProtocol: 'https' };
      }

      const resultHttp = await tryProtocol('http');
      if (resultHttp) {
        return { ...resultHttp, luciProtocol: 'http' };
      }

      return null;
    };

    const detectSshPort = (ip, timeout = 1000) => {
      return new Promise((resolve) => {
        const port = 22;
        const socket = new (net.Socket)();
        socket.setTimeout(timeout);
        socket.on('connect', () => {
          socket.destroy();
          resolve(port);
        });
        socket.on('error', (err) => {
          socket.destroy();
          resolve(null);
        });
        socket.on('timeout', () => {
          socket.destroy();
          resolve(null);
        });
        socket.connect(port, ip);
      });
    };

    const checkIpAndAdd = async (ip, { hostname: discoveredHostname, sshPort: discoveredSshPort } = {}) => {
      if (!ip || checkedIps.has(ip)) return;
      if (allFoundRouters.has(ip)) return;
      checkedIps.add(ip);
      if (debug) console.log(`[discover] Checking IP: ${ip}`); // eslint-disable-line no-console

      const ubusProbes = await Promise.all([
        makeRpcCall(ip, 'https', 'session', 'access', {}),
        makeRpcCall(ip, 'http', 'session', 'access', {}),
      ]);

      const session = ubusProbes.find((s) => s);

      if (session) {
        if (allFoundRouters.has(ip)) return;

        const [sshPort, luciResult, resolvedHostname] = await Promise.all([
          discoveredSshPort || detectSshPort(ip),
          discoveredHostname ? null : getHostnameFromLuci(ip),
          discoveredHostname ? null : resolveHostname(ip),
        ]);

        const finalHostname = discoveredHostname || luciResult?.hostname || resolvedHostname;
        const luciVersion = luciResult?.luciVersion || null;
        let luciPort = null;
        if (luciResult) {
          luciPort = luciResult.luciProtocol === 'https' ? 443 : 80;
        }

        if (!silent) {
          console.log(`[discover] Found OpenWrt router at ${ip} (Hostname: ${finalHostname || 'N/A'})`); // eslint-disable-line no-console
        }
        allFoundRouters.set(ip, {
          ip, hostname: finalHostname, luciVersion, luciPort, sshPort,
        });
      }
    };

    try {
      await new Promise((resolve) => { // eslint-disable-next-line homey-app/global-timers
        setTimeout(resolve, 500);
      });
      if (!silent) {
        console.log('[discover] Scanning local network...'); // eslint-disable-line no-console
      }

      const ipsToTest = new Set();
      const ipToLong = (ip) => ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
      const longToIp = (long) => [(long >>> 24), (long >>> 16) & 255, (long >>> 8) & 255, long & 255].join('.');

      const interfaces = os.networkInterfaces();
      for (const ifaceList of Object.values(interfaces)) {
        for (const iface of ifaceList) {
          if (iface.family === 'IPv4' && !iface.internal) {
            if (debug) console.log(`[discover] Found network interface: ${iface.address}/${iface.netmask}`); // eslint-disable-line no-console
            const ipLong = ipToLong(iface.address);
            const maskLong = ipToLong(iface.netmask);
            const networkAddressLong = ipLong & maskLong;
            const broadcastAddressLong = networkAddressLong + ((-1 >>> 0) - maskLong);
            for (let i = networkAddressLong + 1; i < broadcastAddressLong; i++) {
              ipsToTest.add(longToIp(i));
            }
          }
        }
      }

      const ipArray = Array.from(ipsToTest);
      if (debug) console.log(`[discover] Starting scan of ${ipArray.length} IPs with concurrency ${concurrency}...`); // eslint-disable-line no-console
      let index = 0;
      const worker = async () => {
        while (index < ipArray.length) {
          const ip = ipArray[index++];
          await checkIpAndAdd(ip); // eslint-disable-line no-await-in-loop
        }
      }; // eslint-disable-line consistent-return

      const concurrencyLimit = Math.min(concurrency, ipArray.length);
      await Promise.all(Array.from({ length: concurrencyLimit }).map(worker));
    } catch (err) {
      // keep the routers found so far
    }

    if (!silent) {
      console.log(`[discover] Discovery finished. Found ${allFoundRouters.size} total router(s).`); // eslint-disable-line no-console
    }

    const discoveredRouters = Array.from(allFoundRouters.values());

    const ipToNumber = (ip) => {
      if (typeof ip !== 'string') return Infinity;
      return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0);
    };

    discoveredRouters.sort((a, b) => ipToNumber(a.ip) - ipToNumber(b.ip));
    return discoveredRouters;
  }

  /** @param {object} cache - Known devices by MAC, as stored before the restart. */
  static setPersistentMacCache(cache) {
    if (cache) {
      this.#persistentMacCache = Object.fromEntries(Object.entries(cache).map(([mac, { protocolTraffic, ...device }]) => [mac, device]));
    }
  }

  /**
   * Merges the devices of all routers.
   * @param {object} routerInfo - routerId, routerName and isInternetRouter of the reporting router.
   * @returns {Array<object>} All known devices, online and offline.
   */
  static aggregateDevices(routerInfo, attachedDevices, registeredRouterIds = []) {
    const { routerId, routerName, isInternetRouter } = routerInfo;
    const now = Date.now();

    if (routerId && Array.isArray(attachedDevices)) {
      attachedDevices.forEach((d) => {
        d.routerName = routerName;
        d.routerId = routerId;
      });
      this.#multiRouterCache[routerId] = {
        timestamp: now,
        devices: attachedDevices,
        isInternetRouter: !!isInternetRouter,
      };
    }

    const allDevicesMap = new Map();
    for (const [id, cache] of Object.entries(this.#multiRouterCache)) {
      if (registeredRouterIds.length > 0 && !registeredRouterIds.includes(id)) {
        delete this.#multiRouterCache[id];
        continue;
      }

      if (now - cache.timestamp > 180000) {
        delete this.#multiRouterCache[id];
        continue;
      }
      for (const device of cache.devices) {
        if (!device.mac) continue;
        if (!allDevicesMap.has(device.mac)) allDevicesMap.set(device.mac, []);
        allDevicesMap.get(device.mac).push({ device, timestamp: cache.timestamp });
      }
    }

    const cacheCleanupInterval = 3600000;

    if (now - this.#lastMacCacheCleanup > cacheCleanupInterval) {
      this.#lastMacCacheCleanup = now;
      for (const [mac, entry] of Object.entries(this.#persistentMacCache)) {
        const ttlDays = this.#knownDeviceTTLs.get(mac) || 30;
        const maxOfflineDuration = ttlDays * 24 * 60 * 60 * 1000;
        if (now - entry.lastSeen > maxOfflineDuration) {
          delete this.#persistentMacCache[mac];
        }
      }
    }

    const aggregatedDevices = Array.from(allDevicesMap.values()).map((records) => {
      const device = this.#processDeviceRecords(records, now);
      if (!device) return null;

      device.connected = true;
      return device;
    }).filter((d) => d !== null);

    const onlineMacs = new Set(aggregatedDevices.map((d) => d.mac));
    const registeredRouterIdsSet = new Set(registeredRouterIds);
    // Any router can report a device that roamed since the last run
    const isStartup = now - this.#startupTime < 120000 && registeredRouterIds.some((id) => !this.#multiRouterCache[id]);

    for (const [mac, device] of Object.entries(this.#persistentMacCache)) {
      if (!onlineMacs.has(mac)) {
        let isConnected = false;
        let { connectedVia } = device;

        const routerExists = registeredRouterIdsSet.has(device.routerId);

        if (isStartup && routerExists) {
          isConnected = device.connected;
        } else {
          connectedVia = 'disconnected';
        }
        aggregatedDevices.push({ ...device, connected: isConnected, connectedVia });
      }
    }

    aggregatedDevices.sort((a, b) => b.lastSeen - a.lastSeen);
    this.#knownDevices = aggregatedDevices;
    return this.#knownDevices;
  }

  get loggedIn() {
    return !!this.#sshConnection;
  }

  async login() {
    await this._execSsh('echo ok');
  }

  async logout() {
    return this._disconnectSsh();
  }

  /** @returns {string|null} The comment of a key that this app made, null for a key of the user. */
  static getKeyTag(privateKey) {
    const key = privateKey ? utils.parseKey(normalizePrivateKey(privateKey)) : null;
    return key?.comment?.startsWith(KEY_TAG) ? key.comment : null;
  }

  static hasPassphrase(privateKey) {
    const key = utils.parseKey(normalizePrivateKey(privateKey));
    return key instanceof Error && /encrypted/i.test(key.message);
  }

  /** @returns {string} Start of the comment of all keys that a Homey makes. */
  static getKeyTagPrefix(homeyId) {
    return `${KEY_TAG}${homeyId.replace(/\W/g, '').slice(0, 12)}-`;
  }

  /**
   * Makes a key and lets the router accept it.
   * @returns {Promise<string>} The private key, after a successful login with it.
   */
  async installKey(tagPrefix) {
    const tag = `${tagPrefix}${crypto.randomBytes(4).toString('hex')}`;
    for (const [type, options] of KEY_TYPES) {
      const keys = await generateKeyPair(type, { ...options, comment: tag });
      for (const dir of KEY_DIRS) {
        if (await this._addKey(dir, keys.public.trim(), tag)) {
          if (await this._canLogin(keys.private)) return keys.private;
          await this.removeKeys(tag);
        }
      }
    }
    throw routerError('keyInstallFailed', 'The router does not accept a key');
  }

  async _addKey(dir, publicKey, tag) {
    // Through a new file: with full storage the existing keys stay intact
    const output = await this._execSsh([
      'umask 077',
      dir === '~/.ssh' ? `mkdir -p ${dir}` : `[ "$(id -u)" = 0 ] && [ -d ${dir} ]`,
      `{ f=$(readlink -f ${dir}/authorized_keys); [ -n "$f" ] || f=${dir}/authorized_keys; }`,
      `{ [ ! -f "$f" ] || awk 1 "$f"; echo '${publicKey}'; } > "$f.homey"`,
      `grep -q '${tag}$' "$f.homey"`,
      'mv "$f.homey" "$f"',
      `echo "${SEP}SAVED"`,
    ].join(' && ').concat('; true'));
    return output.includes(`${SEP}SAVED`);
  }

  async _canLogin(privateKey) {
    const router = new this.constructor({
      host: this.#host, sshPort: this.#sshPort, username: this.#username, timeout: this.#timeout, hostKey: this.#hostKey, privateKey,
    });
    try {
      await router.login();
      return true;
    } catch (error) {
      if (error.code === 'authFailed') return false;
      throw error;
    } finally {
      await router.logout();
    }
  }

  /**
   * @param {string} tag - Removes the keys whose comment starts with this.
   * @param {string[]} [keep] - Tags of keys that stay.
   */
  async removeKeys(tag, keep = []) {
    if (![tag, ...keep].every((text) => /^homey-openwrt-[\w-]+$/.test(text))) throw new Error('Invalid key tag');
    const isKept = keep.map((text) => ` || index($0, " ${text}")`).join('');
    await this._execSsh(`umask 077; for d in ${KEY_DIRS.join(' ')}; do f=$(readlink -f $d/authorized_keys); [ -f "$f" ] && grep -q ' ${tag}' "$f" `
      + `&& awk '!index($0, " ${tag}")${isKept}' "$f" > "$f.homey" && mv "$f.homey" "$f"; done; true`);
  }

  /**
   * Slow: runs about 20 commands. Called hourly, or when interfaces changed.
   * @returns {Promise<object>}
   */
  async getStaticRouterInfo() {
    const sections = await this._runSections([
      `echo "${SEP}BOARD"`, 'ubus call system board || true',
      `echo "${SEP}UCI_NET"`, "ubus call uci get '{\"config\":\"network\"}' || true",
      `echo "${SEP}IP_ROUTE_GET"`, 'ip route get 1 2>/dev/null; ip addr show br-lan 2>/dev/null || true',
      `echo "${SEP}UCI_WIFI"`, "ubus call uci get '{\"config\":\"wireless\"}' 2>/dev/null || true",
      `echo "${SEP}ETH0_MAC"`, 'cat /sys/class/net/eth0/address 2>/dev/null || true',
      `echo "${SEP}UCI_DHCP"`, "ubus call uci get '{\"config\":\"dhcp\"}' 2>/dev/null || true",
      `echo "${SEP}UCI_FW"`, "ubus call uci get '{\"config\":\"firewall\"}' 2>/dev/null || true",
      `echo "${SEP}FW_STATUS"`, '/etc/init.d/firewall status 2>/dev/null || true',
      `echo "${SEP}IW_DEVS"`, 'ubus call iwinfo devices 2>/dev/null || true',
      `echo "${SEP}NET_WIFI"`, 'ubus call network.wireless status 2>/dev/null || true',
      `echo "${SEP}NET_DUMP"`, 'ubus call network.interface dump || true',
      `echo "${SEP}SYS_INFO"`, 'ubus call system info || true',
      `echo "${SEP}TOOLS"`, 'test -x /usr/sbin/nlbw && echo nlbwmon; command -v etherwake || command -v ether-wake || true',
      `echo "${SEP}NET_DEVS"`, NET_DEVS_CMD,
      `echo "${SEP}BR_PORTS"`, 'grep . /sys/class/net/*/brif/*/port_no 2>/dev/null || true',
      `echo "${SEP}BRIDGE_VLAN"`, 'bridge vlan show 2>/dev/null || true',
      `echo "${SEP}BRIDGE_FDB"`, 'bridge fdb show 2>/dev/null || true',
      `echo "${SEP}IP_ROUTE_DEF"`, 'ip route show default 2>/dev/null || true',
      `echo "${SEP}IP_NEIGH"`, 'ip neigh show 2>/dev/null || true',
      `echo "${SEP}HOSTS"`, 'cat /etc/hosts || true',
      `echo "${SEP}CPU_MAX_FREQ"`, 'cat /sys/devices/system/cpu/cpufreq/policy*/scaling_max_freq 2>/dev/null || '
        + 'cat /sys/devices/system/cpu/cpufreq/policy*/cpuinfo_max_freq 2>/dev/null || '
        + 'cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_max_freq 2>/dev/null || '
        + 'cat /sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_max_freq 2>/dev/null || '
        + 'awk \'/cpu MHz/ {print $4 * 1000}\' /proc/cpuinfo 2>/dev/null || true',
    ]);

    const board = parseJson(sections.BOARD);
    if (!board.release && !board.kernel) throw routerError('incompleteResponse', 'Router returned no system information');
    const uciNetwork = parseJson(sections.UCI_NET);
    const ipAddrOutput = sections.IP_ROUTE_GET || '';
    const wirelessConfig = parseJson(sections.UCI_WIFI);
    const eth0MacOutput = sections.ETH0_MAC || '';
    const dhcpConfig = parseJson(sections.UCI_DHCP);
    const uciFirewall = parseJson(sections.UCI_FW);
    const firewallStatusOutput = sections.FW_STATUS || '';
    const iwinfoDevices = parseJson(sections.IW_DEVS);
    const wirelessStatus = parseJson(sections.NET_WIFI);
    const interfaceDump = parseJson(sections.NET_DUMP);
    const systemInfo = parseJson(sections.SYS_INFO);
    const toolsOutput = sections.TOOLS || '';
    const bridgeVlanOutput = sections.BRIDGE_VLAN || '';
    const hostsMap = this._parseHosts(sections.HOSTS);
    const fdbOutput = sections.BRIDGE_FDB || '';
    const neighOutput = sections.IP_NEIGH || '';
    const luciVersion = await this._getLuciVersion(`${board.release?.version} ${board.release?.revision}`);

    const cpuMaxFreqOutput = sections.CPU_MAX_FREQ || '';
    const lanConfig = uciNetwork.values?.lan;
    let lanIp = [lanConfig?.ipaddr].flat()[0]?.split('/')[0];
    let lanMac;

    const macMatch = ipAddrOutput.match(/link\/ether (([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})/);
    if (macMatch) {
      lanMac = macMatch[1].toUpperCase();
    }

    if (!lanMac) lanMac = lanConfig?.macaddr;
    if (!lanMac) lanMac = board.network?.lan?.mac;
    if (!lanMac && eth0MacOutput) lanMac = eth0MacOutput.trim().toUpperCase();

    if (!lanIp && interfaceDump && interfaceDump.interface) {
      const lanIface = interfaceDump.interface.find((iface) => iface.interface === 'lan');
      if (lanIface && lanIface['ipv4-address'] && lanIface['ipv4-address'].length > 0) {
        lanIp = lanIface['ipv4-address'][0].address;
      }
    }
    if (!lanIp && ipAddrOutput) {
      const srcMatch = ipAddrOutput.match(/src\s+([0-9.]+)/);
      if (srcMatch) {
        lanIp = srcMatch[1];
      } else {
        const ipMatch = ipAddrOutput.match(/inet\s+([0-9.]+)\//);
        if (ipMatch) lanIp = ipMatch[1];
      }
    }

    let isDHCPserver = false;
    if (dhcpConfig && dhcpConfig.values) {
      for (const section of Object.values(dhcpConfig.values)) {
        if (section['.type'] === 'dhcp' && section.ignore !== '1') {
          isDHCPserver = true;
          break;
        }
      }
    }
    const isFirewall = /\bactive\b/.test(firewallStatusOutput);

    const wanNetworks = this._getWanNetworks(uciFirewall);
    const wan = this._findWan(interfaceDump, wanNetworks);
    const wanInterfaces = this._getWanInterfaces(interfaceDump, wanNetworks);
    const otherIfaces = (interfaceDump.interface || []).filter((iface) => !wanInterfaces.includes(iface.interface));
    if (isOnline(wan)) this.#isInternetRouter = true;
    else if (!wan.interface || otherIfaces.some((iface) => (iface.route || []).some(isDefaultRoute))) this.#isInternetRouter = false;
    else if (this._listWan(interfaceDump, wanNetworks).some(isOnline)) this.#isInternetRouter = true;
    const isInternetRouter = this.#isInternetRouter;
    const wanIp = wan['ipv4-address']?.[0]?.address || null;
    const wanMac = wan?.macaddr || null;
    const wanProto = wan?.proto || null;
    const wanDns = wan['dns-server'] || null;
    const totalMemory = systemInfo.memory?.total;
    const totalMemoryMB = totalMemory ? Math.round(totalMemory / 1048576).toString() : null;

    const isNlbwmonInstalled = /^nlbwmon$/m.test(toolsOutput);
    const etherWakePath = toolsOutput.match(/^\/\S*ether-?wake$/m)?.[0] || null;

    const ifaceToRadio = new Map();
    const ifaceToNetwork = new Map();
    if (wirelessStatus) {
      Object.entries(wirelessStatus).forEach(([radio, status]) => {
        if (status.interfaces) {
          status.interfaces.forEach((iface) => {
            if (iface.ifname) {
              ifaceToRadio.set(iface.ifname, radio);
              if (iface.config && iface.config.network) ifaceToNetwork.set(iface.ifname, iface.config.network);
            }
          });
        }
      });
    }

    let isAP = false;
    const disabledRadios = [];
    if (wirelessConfig && wirelessConfig.values) {
      for (const section of Object.values(wirelessConfig.values)) {
        if (section['.type'] === 'wifi-iface') {
          if (section.mode === 'ap') isAP = true;
          const radioConfig = wirelessConfig.values[section.device];
          if (section.disabled === '1' || radioConfig?.disabled === '1') {
            disabledRadios.push({
              interface: section.device,
              radio: section.device,
              band: RADIO_BANDS[radioConfig?.band] || null,
              ssid: section.ssid,
              mode: section.mode,
              disabled: true,
              network: section.network,
            });
          }
        }
      }
    }

    let wifiInterfaces = iwinfoDevices.devices || [];

    if (wifiInterfaces.length === 0 && wirelessStatus) {
      const ifaces = new Set();
      Object.values(wirelessStatus).forEach((radio) => {
        if (radio.interfaces) {
          radio.interfaces.forEach((iface) => {
            if (iface.ifname) ifaces.add(iface.ifname);
          });
        }
      });
      wifiInterfaces = Array.from(ifaces);
    }

    const radioInfos = [];
    if (wifiInterfaces.length > 0) {
      const infoSections = await this._runSections(wifiInterfaces.flatMap((iface) => [
        `echo "${SEP}${iface}"`, `ubus call iwinfo info '{"device":"${iface}"}' || true`,
      ]));
      for (const iface of wifiInterfaces) {
        const info = parseJson(infoSections[iface]);
        if (Object.keys(info).length > 0) radioInfos.push({ ...info, device: iface });
      }
    }

    if (!isAP && radioInfos.length > 0) {
      const apModes = ['Master', 'ap'];
      if (radioInfos.some((r) => apModes.includes(r.mode))) {
        isAP = true;
      }
    }

    const radioGroups = new Map();
    const getRadioGroup = (name) => {
      if (!radioGroups.has(name)) {
        radioGroups.set(name, {
          radio: name,
          channel: null,
          country: null,
          frequency: null,
          tx_power: null,
          noise: null,
          snr: null,
          bitrate: null,
          clientCount: 0,
          interfaces: [],
        });
      }
      return radioGroups.get(name);
    };

    const portToBridge = this._parseBridgePorts(sections.BR_PORTS || '');

    for (const r of radioInfos) {
      const radioName = ifaceToRadio.get(r.device) || 'unknown';
      const group = getRadioGroup(radioName);

      if (r.channel != null) group.channel = r.channel;
      if (r.country) group.country = r.country;
      if (r.frequency != null) group.frequency = r.frequency;
      if (r.txpower != null) group.txPower = r.txpower;
      if (r.noise != null) group.noise = r.noise;

      group.interfaces.push({
        interface: r.device,
        ssid: r.ssid,
        bssid: r.bssid,
        mode: r.mode,
        signal: null,
        snr: null,
        bitrate: null,
        clientCount: 0,
        connectedDevices: [],
        network: ifaceToNetwork.get(r.device) || null,
        bridge: portToBridge.get(r.device) || null,
        disabled: false,
      });
    }

    for (const d of disabledRadios) {
      const group = getRadioGroup(d.radio);
      group.band = d.band;
      group.interfaces.push({
        interface: d.interface,
        ssid: d.ssid,
        mode: d.mode,
        disabled: true,
        bssid: null,
        signal: null,
        snr: null,
        bitrate: null,
        clientCount: 0,
        connectedDevices: [],
        network: d.network,
        bridge: portToBridge.get(d.interface) || null,
      });
    }

    const wifi = Array.from(radioGroups.values());
    const has6GHz = wifi.some((radio) => radio.frequency >= 5925)
      || Object.values(wirelessConfig.values || {}).some((section) => section['.type'] === 'wifi-device' && section.band === '6g');

    const networks = this._parseNetworks(interfaceDump, portToBridge, wifi, bridgeVlanOutput, uciNetwork);

    const capabilities = {
      hasIpNeigh: neighOutput.includes('lladdr'),
      hasBridgeFdb: fdbOutput.includes('dev') || fdbOutput.includes('master') || fdbOutput.includes('self'),
    };

    const networkToZone = {};
    if (uciFirewall && uciFirewall.values) {
      for (const section of Object.values(uciFirewall.values)) {
        if (section['.type'] === 'zone' && section.name && section.network) {
          const nets = Array.isArray(section.network) ? section.network : section.network.split(/\s+/);
          for (const net of nets) {
            if (net) networkToZone[net] = section.name;
          }
        }
      }
    }

    const staticLanInfo = this._parseNetDevs(sections.NET_DEVS);
    const brPortsOutput = sections.BR_PORTS || '';
    const routeDefOutput = sections.IP_ROUTE_DEF || '';

    let gatewayMac = null;
    let gatewayIface = null;
    let gatewayIp = null;
    const routeMatch = routeDefOutput.match(/default via ([0-9.]+)(?: dev ([^\s]+))?/);
    if (routeMatch) {
      gatewayIp = routeMatch[1];
      gatewayIface = routeMatch[2];
      gatewayMac = findNeighMac(neighOutput, gatewayIp);
    }

    const cpuMaxFreq = [];
    if (cpuMaxFreqOutput) {
      const lines = cpuMaxFreqOutput.trim().split('\n');
      for (const line of lines) {
        const val = parseInt(line.trim(), 10);
        if (!Number.isNaN(val)) {
          cpuMaxFreq.push(Math.round(val / 1000));
        }
      }
    }

    this.#supportsCpuScaling = cpuMaxFreq.length > 0;

    const lanInfo = this._parseLanInfo({
      staticLanInfo,
      gatewayMac,
      gatewayIface,
      interfaceDump,
      wifiInterfaces,
      wanInterfaces,
      brPortsOutput,
      networks,
      portToBridge,
    });

    this.#staticRouterInfo = {
      uniqueId: lanMac,
      ip: lanIp,
      mac: lanMac,
      isInternetRouter,
      isDhcpServer: isDHCPserver,
      isFirewall,
      isAp: isAP,
      has6GHz,
      isNlbwmonInstalled,
      etherWakePath,
      wanNetworks,
      model: board?.model,
      firmwareVersion: board?.release?.version,
      luciVersion,
      architecture: board?.system,
      kernelVersion: board?.kernel,
      hostname: board?.hostname,
      uptime: null,
      localtime: null,
      loadAverage: null,
      temperature: null,
      cpuUsage: null,
      totalMemory,
      totalMemoryMB,
      memory: {
        free: null,
        available: null,
        usage: null,
      },
      wan: {
        up: null,
        uptime: null,
        ipAddress: wanIp,
        macAddress: wanMac?.toUpperCase() || null,
        protocol: wanProto,
        gateway: wan?.route?.[0]?.nexthop || null,
        dnsServers: wanDns,
        stats: null,
        bridge: portToBridge.get(wan.device) || null,
      },
      networks,
      wifi,
      ...lanInfo,
      staticLanInfo,
      gatewayMac,
      gatewayIface,
      gatewayIp,
      portToBridge,
      brPortsOutput,
      bridgeVlanOutput,
      wifiInterfaces,
      uciNetwork,
      hostsMap,
      capabilities,
      wanInterfaces,
      networkToZone,
      cpuMaxFreq,
      supportsCpuScaling: this.#supportsCpuScaling,
    };

    this.#staticRefreshedAt = Date.now();
    this.#staticStale = false;
    // The next poll reads the WiFi interfaces again; there may be none left
    Object.keys(this.#cachedSections).filter((key) => key.startsWith('WIFI:')).forEach((key) => delete this.#cachedSections[key]);
    this.#lastHeavyPoll = 0;
    return this.#staticRouterInfo;
  }

  /**
   * @returns {Promise<{routerInfo: object, attachedDevices: Array<object>}>}
   * @throws {Error} If the router cannot be reached or returns incomplete data.
   */
  async getRouterStatus() {
    if (!this.#staticRouterInfo || (this.#staticStale && Date.now() - this.#staticRefreshedAt > 2 * 60 * 1000)) await this.getStaticRouterInfo();
    const {
      uniqueId, ip: staticIp, mac: staticMac, wifi: staticWifi, wan: staticWan, gatewayMac, gatewayIface, gatewayIp,
      isDhcpServer, isFirewall, isAp, isNlbwmonInstalled, wanNetworks, capabilities, cpuMaxFreq,
      model, firmwareVersion, architecture, kernelVersion, hostname, totalMemory, totalMemoryMB, luciVersion,
      isInternetRouter,
    } = this.#staticRouterInfo;

    const staticSystem = {
      model,
      firmwareVersion,
      luciVersion,
      architecture,
      kernelVersion,
      hostname,
    };

    const wifiInterfaces = [];
    const disabledRadios = [];
    const ifaceToRadio = new Map();
    const ifaceToNetwork = new Map();

    for (const group of staticWifi) {
      for (const iface of group.interfaces) {
        if (iface.interface) {
          ifaceToRadio.set(iface.interface, group.radio);
          if (iface.network) ifaceToNetwork.set(iface.interface, iface.network);
        }
        if (iface.disabled) {
          disabledRadios.push({
            interface: iface.interface,
            radio: group.radio,
            band: group.band,
            ssid: iface.ssid,
            mode: iface.mode,
            disabled: true,
            network: iface.network,
          });
        } else {
          wifiInterfaces.push(iface.interface);
        }
      }
    }

    const now = Date.now();
    const doHeavy = now - this.#lastHeavyPoll > HEAVY_INTERVAL;
    const doTraffic = isNlbwmonInstalled && isInternetRouter && now - this.#lastTrafficPoll >= TRAFFIC_INTERVAL;
    const commands = [
      `echo "${SEP}SYS"`, 'ubus call system info || true',
      `echo "${SEP}TEMP"`, 'cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || true',
      `echo "${SEP}CPU"`, 'cat /proc/stat || true',
    ];

    if (this.#supportsCpuScaling) {
      commands.push(
        `echo "${SEP}CPU_FREQ"`,
        'cat /sys/devices/system/cpu/cpufreq/policy*/scaling_cur_freq 2>/dev/null || '
          + 'cat /sys/devices/system/cpu/cpufreq/policy*/cpuinfo_cur_freq 2>/dev/null || '
          + 'cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_cur_freq 2>/dev/null || '
          + 'cat /sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_cur_freq 2>/dev/null || '
          + 'awk \'/cpu MHz/ {print $4 * 1000}\' /proc/cpuinfo 2>/dev/null || true',
      );
    }

    commands.push(`echo "${SEP}TRAFFIC"`, 'cat /proc/net/dev || true');
    if (capabilities.hasBridgeFdb) commands.push(`echo "${SEP}BRIDGE_FDB"`, 'bridge fdb show 2>/dev/null || true');

    if (doHeavy) {
      commands.push(
        `echo "${SEP}NET"`, 'ubus call network.interface dump || true',
        `echo "${SEP}NET_DEVS"`, NET_DEVS_CMD,
      );
      if (isInternetRouter) {
        commands.push(`echo "${SEP}CONNTRACK"`,
          'awk -F\'src=\' \'{split($2,a," ");c[a[1]]++} END {for(i in c) print i,c[i]}\' /proc/net/nf_conntrack 2>/dev/null || true');
      }
      if (isFirewall) {
        commands.push(`echo "${SEP}FW_CONFIG"`, "ubus call uci get '{\"config\":\"firewall\"}' || true");
      }
    }

    if (isDhcpServer) {
      commands.push(`echo "${SEP}DHCP"`, 'cat /tmp/dhcp.leases || true');
    }
    if (doTraffic) {
      commands.push(`echo "${SEP}NLBW"`, '/usr/sbin/nlbw -c json -g mac 2>/dev/null || true');
    }

    if (!capabilities?.hasBridgeFdb) {
      commands.push(`echo "${SEP}BRCTL_MACS"`, 'for b in /sys/class/net/br-*; do echo "BR:$b"; brctl showmacs $(basename $b) 2>/dev/null || true; done');
    }

    if (isInternetRouter || isDhcpServer) {
      commands.push(
        `echo "${SEP}ARP_NEIGH"`, 'ip neigh || true',
      );
      if (!capabilities?.hasIpNeigh) {
        commands.push(`echo "${SEP}ARP_PROC"`, 'cat /proc/net/arp || true');
      }
    }

    if (wifiInterfaces.length > 0) {
      wifiInterfaces.forEach((iface) => {
        if (doHeavy) {
          commands.push(`echo "${SEP}WIFI:${iface}"`);
          commands.push(`ubus call iwinfo info '{"device":"${iface}"}' || true`);
        }
        if (isAp) {
          commands.push(`echo "${SEP}WIFI_ASSOC:${iface}"`);
          commands.push(`ubus call iwinfo assoclist '{"device":"${iface}"}' || true`);
        }
      });
    }

    const sections = await this._runSections(commands);
    // The local time of the router jumps when daylight saving time starts or ends
    const readAt = Date.now();
    const system = parseJson(sections.SYS);
    if (!system.memory) throw routerError('incompleteResponse', 'Router returned no system status');

    if (doHeavy) {
      this.#lastHeavyPoll = now;
      if (sections.NET) {
        this.#cachedSections.NET = sections.NET;
      }
      if (sections.FW_CONFIG) {
        this.#cachedSections.FW_CONFIG = sections.FW_CONFIG;
      }
      const netDevs = this._parseNetDevs(sections.NET_DEVS);
      if (Object.keys(netDevs).length > 0) {
        const names = (devs) => Object.keys(devs).filter((d) => !/^(veth|tun|tap|wg|ppp|docker|ifb)/.test(d)).sort().join();
        if (names(netDevs) !== names(this.#staticRouterInfo.staticLanInfo)) this.#staticStale = true;
        this.#staticRouterInfo.staticLanInfo = netDevs;
      }
      const wifiInfoKeys = Object.keys(sections).filter((k) => k.startsWith('WIFI:'));
      if (wifiInfoKeys.length > 0) {
        Object.keys(this.#cachedSections).forEach((k) => {
          if (k.startsWith('WIFI:')) delete this.#cachedSections[k];
        });
        wifiInfoKeys.forEach((k) => {
          this.#cachedSections[k] = sections[k];
        });
      }
    }

    if (!sections.NET && this.#cachedSections.NET) {
      sections.NET = this.#cachedSections.NET;
    }
    if (!sections.FW_CONFIG && this.#cachedSections.FW_CONFIG) {
      sections.FW_CONFIG = this.#cachedSections.FW_CONFIG;
    }
    Object.keys(this.#cachedSections).forEach((k) => {
      if (k.startsWith('WIFI:') && !sections[k]) {
        sections[k] = this.#cachedSections[k];
      }
    });

    const interfaceDump = parseJson(sections.NET);
    const firewallConfig = parseJson(sections.FW_CONFIG);
    const tempOutput = sections.TEMP || '';
    const cpuOutput = sections.CPU || '';
    const cpuFreqOutput = sections.CPU_FREQ || '';
    const trafficOutput = sections.TRAFFIC || '';
    const fdbOutput = sections.BRIDGE_FDB || '';
    const brctlOutput = sections.BRCTL_MACS || '';

    const {
      portToBridge, brPortsOutput, bridgeVlanOutput, staticLanInfo,
    } = this.#staticRouterInfo;

    const wan = this._findWan(interfaceDump, wanNetworks);
    const wanInterfaces = this._getWanInterfaces(interfaceDump, wanNetworks);

    const leaseMap = this._parseDhcpLeases(sections.DHCP);
    const { hostsMap } = this.#staticRouterInfo;
    const nlbwData = this._parseNlbwmonData(sections.NLBW);
    if (nlbwData) this.#lastTrafficPoll = now;
    const connData = this._parseConntrack(sections.CONNTRACK, sections.ARP_NEIGH);

    const radioInfos = [];
    const wifiInterfaceSsidMap = new Map();
    const wifiInterfaceFreqMap = new Map();
    const seenThisRun = new Map();

    const wifiData = new Map(); // iface -> { info, assoc }
    for (const [key, content] of Object.entries(sections)) {
      if (key.startsWith('WIFI:')) {
        const iface = key.substring(5);
        if (!wifiData.has(iface)) wifiData.set(iface, {});
        try {
          wifiData.get(iface).info = JSON.parse(content);
        } catch (e) { /* ignore */ }
      } else if (key.startsWith('WIFI_ASSOC:')) {
        const iface = key.substring(11);
        if (!wifiData.has(iface)) wifiData.set(iface, {});
        try {
          wifiData.get(iface).assoc = JSON.parse(content);
        } catch (e) { /* ignore */ }
      }
    }

    for (const [iface, data] of wifiData) {
      this._processWirelessClientData(iface, data.info, data.assoc, seenThisRun, leaseMap, hostsMap, wifiInterfaceSsidMap, wifiInterfaceFreqMap);
      if (data.info) {
        const clientCount = data.assoc?.results?.length || 0;
        const connectedDevices = data.assoc?.results?.map((c) => c.mac) || [];
        radioInfos.push({
          ...data.info, device: iface, clientCount, connectedDevices,
        });
      }
    }

    const trafficStats = this._parseProcNetDev(trafficOutput);

    const routerInfo = await this._buildRouterInfoObject({
      timestamp: readAt,
      system,
      wan,
      interfaceDump,
      tempOutput,
      cpuOutput,
      cpuFreqOutput,
      cpuMaxFreq,
      trafficStats,
      radioInfos,
      disabledRadios,
      ifaceToRadio,
      ifaceToNetwork,
      staticSystem,
      staticIp,
      staticMac,
      staticWan,
      uniqueId,
      isDhcpServer,
      isFirewall,
      isAp,
      totalMemory,
      totalMemoryMB,
      portToBridge,
      bridgeVlanOutput,
      uciNetwork: this.#staticRouterInfo.uciNetwork,
    });

    const currentGatewayMac = (gatewayIp && findNeighMac(sections.ARP_NEIGH, gatewayIp)) || gatewayMac;

    const lanInfo = this._parseLanInfo({
      staticLanInfo,
      gatewayMac: currentGatewayMac,
      gatewayIface,
      fdbOutput,
      portToBridge,
      brPortsOutput,
      brctlOutput,
      interfaceDump,
      trafficStats,
      wifiInterfaces,
      wanInterfaces,
      networks: routerInfo.networks,
    });
    Object.assign(routerInfo, lanInfo);

    this._parseArpTable(sections.ARP_NEIGH, sections.ARP_PROC, seenThisRun, leaseMap, hostsMap);

    const fdbMacs = this._parseFdbForDevices(sections.BRIDGE_FDB, sections.BRCTL_MACS);

    const resolutionPromises = [];
    for (const device of seenThisRun.values()) {
      if (device.name === 'unknown' && device.ip !== 'unknown') {
        resolutionPromises.push(
          resolveHostnameCached(device.ip).then((name) => {
            if (name) {
              device.name = name.split('.')[0];
            }
          }),
        );
      }
    }
    if (resolutionPromises.length > 0) {
      await Promise.all(resolutionPromises);
    }

    for (const [mac, device] of seenThisRun) {
      const traffic = nlbwData?.get(mac);
      if (traffic) {
        device.rxBytes = traffic.rxBytes;
        device.txBytes = traffic.txBytes;
        device.trafficTimestamp = readAt;
      }
      if (connData) device.connections = { total: connData.get(mac) || 0 };
    }

    const attachedDevices = this._updateDeviceCacheAndBuildList(seenThisRun, now, wifiInterfaceSsidMap, wifiInterfaceFreqMap, fdbMacs, wifiInterfaces);
    routerInfo.wanInterfaces = wanInterfaces;
    if (isFirewall) {
      routerInfo.blockedMacs = this._getBlockedMacs(firewallConfig);
    }
    this._enrichDevicesWithLanInfo(attachedDevices, routerInfo);

    const finalDevices = attachedDevices.filter((d) => d.connectedVia !== 'uplink');
    routerInfo.totalClientCount = finalDevices.length;

    return { routerInfo, attachedDevices: finalDevices };
  }

  get isNlbwmonInstalled() {
    return !!this.#staticRouterInfo?.isNlbwmonInstalled;
  }

  get isEtherWakeInstalled() {
    return !!this.#staticRouterInfo?.etherWakePath;
  }

  /** @throws {Error} If there is too little storage or the installation fails. */
  async installPackage(name) {
    const df = await this._execSsh('df -k / | tail -n 1');
    const freeKb = Number(df.trim().split(/\s+/).slice(-3)[0]);
    if (freeKb < 1024) throw routerError('installFailed', `Not enough storage to install ${name}: ${freeKb} kB free`);
    const output = await this._execSsh(
      `if command -v apk >/dev/null; then apk update && apk add ${name}; else opkg update && opkg install ${name}; fi 2>&1 && echo INSTALL_OK`,
      INSTALL_TIMEOUT,
    );
    if (!output.includes('INSTALL_OK')) throw routerError('installFailed', `Failed to install ${name}: ${output.trim().slice(-200)}`);
  }

  /** Makes the next poll read the traffic counters, whatever the interval. */
  forceTrafficRefresh() {
    this.#lastTrafficPoll = 0;
  }

  /**
   * Wakes through the router, or from Homey if that fails.
   * @param {string} [password] - SecureOn password, as a MAC address.
   */
  async wakeOnLan(mac, password) {
    if (!mac) throw routerError('invalidMac', 'MAC address is required');

    if (!MAC_REGEX.test(mac)) {
      throw routerError('invalidMac', 'Invalid MAC address format');
    }

    let options = '-b';
    if (password && password !== '00:00:00:00:00:00') {
      if (!MAC_REGEX.test(password)) throw routerError('invalidPassword', 'Invalid password format');
      options += ` -p ${password.replace(/-/g, ':')}`;
    }

    try {
      if (!this.#staticRouterInfo) await this.getStaticRouterInfo();
      const { etherWakePath, networks, wanInterfaces } = this.#staticRouterInfo;
      const devices = [...new Set(Object.values(networks)
        .filter((net) => net.up && net.protocol !== 'none')
        .map((net) => net.l3Device || net.device)
        .filter((dev) => dev && dev !== 'lo' && !wanInterfaces.includes(dev)))];
      if (!etherWakePath || devices.length === 0) throw routerError('wolFailed', 'etherwake is not available');
      const target = mac.replace(/-/g, ':');
      const output = await this._execSsh(`for d in ${devices.join(' ')}; do ${etherWakePath} -i $d ${options} ${target} >/dev/null 2>&1 && echo sent; done; true`);
      if (!output.includes('sent')) throw routerError('wolFailed', 'etherwake failed');
    } catch (e) {
      await this._sendWolNative(mac, password);
    }
  }

  /** Only reaches the subnet of Homey. */
  _sendWolNative(mac, password) {
    return new Promise((resolve, reject) => {
      try {
        const macParts = mac.replace(/[^0-9a-fA-F]/g, '').match(/.{1,2}/g);
        if (!macParts || macParts.length !== 6) throw new Error('Invalid MAC address');

        const pwdParts = (password && password !== '00:00:00:00:00:00')
          ? password.replace(/[^0-9a-fA-F]/g, '').match(/.{1,2}/g)
          : null;

        const bufferSize = 6 + 16 * 6 + (pwdParts ? 6 : 0);
        const buffer = Buffer.alloc(bufferSize);

        buffer.fill(0xff, 0, 6);

        for (let i = 0; i < 16; i += 1) {
          for (let j = 0; j < 6; j += 1) {
            buffer[6 + i * 6 + j] = parseInt(macParts[j], 16);
          }
        }

        if (pwdParts && pwdParts.length === 6) {
          const offset = 6 + 16 * 6;
          for (let j = 0; j < 6; j += 1) {
            buffer[offset + j] = parseInt(pwdParts[j], 16);
          }
        }

        const socket = dgram.createSocket('udp4');
        socket.on('error', (err) => {
          socket.close();
          reject(err);
        });

        socket.bind(() => {
          socket.setBroadcast(true);
          socket.send(buffer, 0, buffer.length, 9, '255.255.255.255', (err) => {
            socket.close();
            if (err) reject(err);
            else resolve(true);
          });
        });
      } catch (error) {
        reject(error);
      }
    });
  }

  /** @param {string} [radioDevice] - For example radio0; omit for all radios with this SSID. */
  async setWifiState(ssid, enabled, radioDevice) {
    if (!ssid) throw new Error('SSID is required');

    const wirelessConfig = await this._ubusSsh('uci', 'get', { config: 'wireless' });

    if (!wirelessConfig || !wirelessConfig.values) {
      throw new Error('Failed to retrieve wireless config');
    }

    const sectionsToUpdate = [];
    const radiosToCheck = new Set();

    for (const [sectionId, section] of Object.entries(wirelessConfig.values)) {
      if (section['.type'] === 'wifi-iface' && section.ssid === ssid) {
        if (radioDevice && section.device !== radioDevice) continue;
        sectionsToUpdate.push(sectionId);
        if (enabled && section.device) {
          radiosToCheck.add(section.device);
        }
      }
    }

    if (sectionsToUpdate.length === 0) {
      const msg = radioDevice
        ? `No WiFi interface found with SSID '${ssid}' on radio '${radioDevice}'`
        : `No WiFi interface found with SSID '${ssid}'`;
      throw routerError('ssidNotFound', msg);
    }

    if (enabled) {
      for (const radioName of radiosToCheck) {
        const radioSection = wirelessConfig.values[radioName];
        if (radioSection && radioSection['.type'] === 'wifi-device' && radioSection.disabled === '1') {
          await this._execSsh(`uci set wireless.${radioName}.disabled='0'`);
        }
      }
    }

    for (const sectionId of sectionsToUpdate) {
      const val = enabled ? '0' : '1';
      await this._execSsh(`uci set wireless.${sectionId}.disabled='${val}'`);
    }

    await this._execSsh('uci commit wireless');
    await this._execSsh('wifi reload');
  }

  /** @param {string} radio - For example radio0. */
  async setRadioState(radio, enabled) {
    if (!radio) throw new Error('Radio device is required');

    const wirelessConfig = await this._ubusSsh('uci', 'get', { config: 'wireless' });

    if (!wirelessConfig || !wirelessConfig.values) {
      throw new Error('Failed to retrieve wireless config');
    }

    const section = wirelessConfig.values[radio];
    if (!section || section['.type'] !== 'wifi-device') {
      throw routerError('radioNotFound', `Radio '${radio}' not found`);
    }

    const isDisabled = section.disabled === '1';
    const shouldDisable = !enabled;

    if (isDisabled === shouldDisable) return;

    const val = shouldDisable ? '1' : '0';
    await this._execSsh(`uci set wireless.${radio}.disabled='${val}'`);
    await this._execSsh('uci commit wireless');
    await this._execSsh('wifi reload');
  }

  async reboot() {
    await this._execSsh('(sleep 2; reboot) >/dev/null 2>&1 &');
  }

  /** @param {number} [seconds] - Offline after; omit for the default. */
  static setDeviceTTL(mac, seconds) {
    if (Number(seconds) > 0) this.#offlineTTLs.set(mac.toUpperCase(), Number(seconds));
    else this.#offlineTTLs.delete(mac.toUpperCase());
  }

  /** @param {number} [days] - Remembered while offline; omit for the default. */
  static setKnownDeviceTTL(mac, days) {
    if (Number(days) > 0) this.#knownDeviceTTLs.set(mac.toUpperCase(), Number(days));
    else this.#knownDeviceTTLs.delete(mac.toUpperCase());
  }

  /**
   * @param {string|string[]} mac - One or more MAC addresses.
   * @param {string} state - 'block' or 'allow'.
   * @param {string} [blockType] - 'wan', 'lan' or 'all'.
   */
  async setDevice(mac, state, blockType = 'wan') {
    if (!this.#staticRouterInfo) await this.getStaticRouterInfo();
    if (!this.#staticRouterInfo.isFirewall) {
      throw routerError('noFirewall', 'This router does not have firewall capabilities enabled.');
    }

    const macs = [mac].flat();
    if (macs.length === 0 || !macs.every((m) => MAC_REGEX.test(m))) throw routerError('invalidMac', 'Invalid MAC address format');
    if (state !== 'block' && state !== 'allow') {
      throw new Error('State must be "block" or "allow".');
    }
    if (!['wan', 'lan', 'all'].includes(blockType)) {
      throw new Error('Block type must be "wan", "lan" or "all".');
    }

    const macsLower = macs.map((m) => m.toLowerCase().replace(/-/g, ':'));

    const firewallConfig = await this._ubusSsh('uci', 'get', { config: 'firewall' });

    const allZones = new Set();
    if (firewallConfig && firewallConfig.values) {
      for (const section of Object.values(firewallConfig.values)) {
        if (section['.type'] === 'zone' && section.name) {
          allZones.add(section.name);
        }
      }
    }
    if (allZones.size === 0) {
      allZones.add('lan');
      allZones.add('wan');
    }

    const srcZones = Array.from(allZones).filter((z) => z !== 'wan');
    const wanZones = this._getWanZones(firewallConfig);

    const abstractTypes = (blockType === 'all') ? ['wan', 'lan'] : [blockType];
    if (state === 'block' && abstractTypes.includes('wan') && wanZones.length === 0) {
      throw routerError('commandFailed', 'No WAN zone found in the firewall');
    }

    const uciBatchCommands = [];
    const addRule = (name, src, macLower, options) => uciBatchCommands.push(
      'add firewall rule',
      ...Object.entries({
        name, src, src_mac: macLower, ...options, target: 'REJECT', enabled: '1',
      }).map(([key, value]) => `set firewall.@rule[-1].${key}='${value}'`),
      'reorder firewall.@rule[-1]=0',
    );

    const rulePrefixes = macsLower.flatMap((m) => abstractTypes.map((type) => `Homey_block_${type}_${m.replace(/:/g, '')}`));
    for (const [sectionId, section] of Object.entries(firewallConfig?.values || {})) {
      if (section['.type'] === 'rule' && rulePrefixes.some((prefix) => section.name?.startsWith(prefix))) {
        uciBatchCommands.push(`delete firewall.${sectionId}`);
      }
    }

    if (state === 'block') {
      const privateRanges = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'];
      for (const macLower of macsLower) {
        const macClean = macLower.replace(/:/g, '');
        for (const src of srcZones) {
          if (abstractTypes.includes('wan')) {
            for (const dest of wanZones.filter((zone) => zone !== src)) {
              addRule(`Homey_block_wan_${macClean}_src_${src}_dest_${dest}`, src, macLower, { dest });
            }
          }
          if (abstractTypes.includes('lan')) {
            for (const range of privateRanges) {
              addRule(`Homey_block_lan_${macClean}_src_${src}_dest_${range.replace(/\//g, '_')}`, src, macLower, { dest: '*', dest_ip: range });
            }
          }
        }
      }
    }

    if (uciBatchCommands.length > 0) {
      const script = [
        'set -e',
        'uci batch <<EOF',
        ...uciBatchCommands,
        'EOF',
        'uci commit firewall',
        `echo "${SEP}SAVED"`,
        `(set +e; /etc/init.d/firewall reload; ${state === 'block'
          ? `for ip in $(ip neigh | awk 'tolower($0) ~ /${macsLower.join('|')}/ {print $1}'); do echo "$ip" > /proc/net/nf_conntrack; done` : 'true'}) >/dev/null 2>&1 &`,
      ];

      try {
        // A failed script resolves too if it had output, such as the ids of the added rules
        const output = await this._execSsh(script.join('\n'));
        if (!output.includes(`${SEP}SAVED`)) throw routerError('commandFailed', 'The firewall rules were not saved');
        this.#lastHeavyPoll = 0;
        delete this.#cachedSections.FW_CONFIG;
      } catch (e) {
        try {
          await this._execSsh('uci revert firewall');
        } catch (revertErr) {
          // ignore
        }
        throw e;
      }
    }
  }

  /** @returns {Promise<string|boolean>} 'wan', 'lan', 'all', or false. */
  async isDeviceBlocked(mac) {
    if (!mac) {
      throw new Error('MAC address is required.');
    }

    if (!this.#staticRouterInfo) await this.getStaticRouterInfo();
    if (!this.#staticRouterInfo.isFirewall) {
      throw routerError('noFirewall', 'This router does not have firewall capabilities enabled.');
    }

    const macClean = mac.toLowerCase().replace(/:/g, '');

    const firewallConfig = await this._ubusSsh('uci', 'get', { config: 'firewall' });
    if (!firewallConfig || !firewallConfig.values) return false;

    let wanBlocked = false;
    let lanBlocked = false;

    for (const section of Object.values(firewallConfig.values)) {
      if (section['.type'] === 'rule' && section.name) {
        if (section.name.startsWith(`Homey_block_wan_${macClean}`)) {
          if (section.enabled === '1' || section.enabled === undefined) {
            wanBlocked = true;
          }
        }
        if (section.name.startsWith(`Homey_block_lan_${macClean}`)) {
          if (section.enabled === '1' || section.enabled === undefined) {
            lanBlocked = true;
          }
        }
      }
    }

    if (wanBlocked && lanBlocked) return 'all';
    if (wanBlocked) return 'wan';
    if (lanBlocked) return 'lan';
    return false;
  }

  /** Identity of the router: known, or accepted at the first connection. */
  get hostKey() {
    return this.#hostKey;
  }

  _setSshConfig() {
    this.#sshConfig = {
      host: this.#host,
      port: this.#sshPort,
      username: this.#username,
      readyTimeout: this.#timeout,
      ...(this.#privateKey
        ? { // Only the key: a router without password also accepts a login without a valid key
          privateKey: normalizePrivateKey(this.#privateKey), passphrase: this.#password || undefined, authHandler: ['publickey'],
        }
        : { password: this.#password }),
    };
  }

  _connectSsh() {
    if (this.#sshConnection) return this.#sshConnection;
    if (!this.#sshConnecting) {
      this.#sshConnecting = this._openConnection().finally(() => {
        this.#sshConnecting = null;
      });
    }
    return this.#sshConnecting;
  }

  _openConnection() {
    return new Promise((resolve, reject) => {
      const client = new Client();
      let offeredKey = '';
      const isTrusted = () => !this.#hostKey || this.#hostKey === offeredKey;
      const onLost = (error) => {
        if (this.#sshConnection === client) this.#sshConnection = null;
        let code = error?.level === 'client-authentication' ? 'authFailed' : 'connectionError';
        if (offeredKey && !isTrusted()) code = 'hostKeyChanged';
        reject(routerError(code, `SSH connection failed: ${error?.message || 'closed by router'}`));
      };
      client
        .on('ready', () => {
          this.#sshConnection = client;
          this.#hostKey = offeredKey;
          resolve(client);
        })
        .on('error', onLost)
        .on('end', () => onLost())
        .on('close', () => onLost());

      const knownType = this.#hostKey.split(' ')[0].replace('ssh-rsa', 'rsa');
      const isKnownType = (algo) => !!knownType && algo.replace('ssh-rsa', 'rsa').startsWith(knownType);
      try {
        client.connect({
          ...this.#sshConfig,
          keepaliveInterval: 15000,
          keepaliveCountMax: 3,
          algorithms: { serverHostKey: [...HOST_KEY_ALGOS].sort((a, b) => isKnownType(b) - isKnownType(a)) },
          hostVerifier: (key) => {
            offeredKey = hostKeyId(key);
            return isTrusted();
          },
        });
      } catch (error) {
        reject(routerError(/privateKey/.test(error.message) ? 'invalidKey' : 'connectionError', error.message));
      }
    });
  }

  async _disconnectSsh() {
    const client = this.#sshConnection || await this.#sshConnecting?.catch(() => null);
    if (!client) return;
    if (this.#sshConnection === client) this.#sshConnection = null;
    await new Promise((resolve) => { // eslint-disable-next-line homey-app/global-timers
      const timer = setTimeout(() => {
        client.destroy();
        resolve();
      }, 2000);
      client.once('close', () => {
        clearTimeout(timer); // eslint-disable-line homey-app/global-timers
        resolve();
      });
      client.end();
    });
  }

  async _execSsh(command, timeout = EXEC_TIMEOUT) {
    const run = async () => this._execOnClient(await this._connectSsh(), command, timeout);
    this.#sshCommandQueue = this.#sshCommandQueue.then(run, run);
    return this.#sshCommandQueue;
  }

  _dropConnection(client) {
    if (this.#sshConnection === client) this.#sshConnection = null;
    client.destroy();
  }

  _execOnClient(client, command, timeout) {
    return new Promise((resolve, reject) => {
      const stdout = [];
      const stderr = [];
      let timer = null;
      const finish = (error, output) => {
        clearTimeout(timer); // eslint-disable-line homey-app/global-timers
        client.removeListener('close', onClose); // eslint-disable-line no-use-before-define
        if (error) reject(error);
        else resolve(output);
      };
      const onClose = () => finish(routerError('connectionError', 'SSH connection lost'));
      client.once('close', onClose);
      // eslint-disable-next-line homey-app/global-timers
      timer = setTimeout(() => {
        finish(routerError('connectionError', 'SSH command timed out'));
        this._dropConnection(client);
      }, timeout);

      const pipe = command.length > 2048;
      try {
        client.exec(pipe ? 'sh' : command, { pty: false }, (err, stream) => {
          if (err) {
            finish(err);
            this._dropConnection(client);
            return;
          }
          stream.on('data', (data) => stdout.push(data));
          stream.stderr.on('data', (data) => stderr.push(data));
          stream.on('close', (code) => {
            const output = Buffer.concat(stdout).toString();
            if (code === undefined || code === null) finish(routerError('connectionError', 'SSH connection lost'));
            else if (code === 0 || output.length > 0) finish(null, output);
            else finish(new Error(Buffer.concat(stderr).toString() || `SSH exit code ${code}`));
          });
          if (pipe) stream.end(command);
        });
      } catch (error) {
        finish(routerError('connectionError', error.message));
        this._dropConnection(client);
      }
    });
  }

  /**
   * Runs commands that each write a `${SEP}<name>` line before their output.
   * @returns {Promise<object>} Output by section name.
   */
  async _runSections(commands) {
    const output = await this._execSsh([...commands, `echo "${SEP}END"`].join('; '));
    const sections = {};
    for (const part of output.split(SEP)) {
      const newlineIdx = part.indexOf('\n');
      if (newlineIdx > 0) sections[part.substring(0, newlineIdx).trim()] = part.substring(newlineIdx + 1);
    }
    if (sections.END === undefined) throw routerError('incompleteResponse', 'Incomplete response from router');
    return sections;
  }

  async _getLuciVersion(firmware) {
    if (this.#luciInfo?.firmware !== firmware) {
      const output = await this._execSsh(
        '{ if command -v apk >/dev/null; then apk list -I luci-base; else opkg list-installed luci-base; fi; } 2>/dev/null; true',
      );
      const match = output.match(/luci-base\s+-\s+(.+)/) || output.match(/luci-base-([^\s]+)/);
      this.#luciInfo = { firmware, version: match ? match[1].trim() : null };
    }
    return this.#luciInfo.version;
  }

  async _ubusSsh(object, method, params = {}) {
    const command = `ubus call ${object} ${method} '${JSON.stringify(params)}'`;
    const result = await this._execSsh(command);
    try {
      return JSON.parse(result);
    } catch (e) {
      throw new Error(`Failed to parse ubus output for ${object}.${method}: ${result}`);
    }
  }

  _getWanNetworks(uciFirewall) {
    const names = new Set(['wan']);
    for (const section of Object.values(uciFirewall.values || {})) {
      if (section['.type'] === 'zone' && (section.name === 'wan' || section.masq === '1')) {
        const nets = Array.isArray(section.network) ? section.network : (section.network || '').split(/\s+/);
        nets.filter((net) => net && net !== 'lan').forEach((net) => names.add(net));
      }
    }
    return [...names];
  }

  /** @returns {string[]} Names of the firewall zones that lead to the internet, including a VPN. */
  _getWanZones(uciFirewall) {
    const zones = Object.values(uciFirewall?.values || {}).filter((section) => section['.type'] === 'zone' && section.name);
    if (zones.length === 0) return ['wan'];
    return [...new Set(zones.filter(({ name, network, masq }) => {
      const nets = [network || ''].flat().flatMap((net) => net.split(/\s+/));
      return name === 'wan' || nets.includes('wan') || (masq === '1' && !nets.includes('lan'));
    }).map(({ name }) => name))];
  }

  _listWan(interfaceDump, wanNetworks) {
    return (interfaceDump.interface || []).filter(({ interface: name }) => wanNetworks.some((net) => name === net || name.startsWith(`${net}_`)));
  }

  _getWanInterfaces(interfaceDump, wanNetworks) {
    return [...new Set(this._listWan(interfaceDump, wanNetworks)
      .flatMap((iface) => [iface.interface, iface.device, iface.l3_device]).filter(Boolean))];
  }

  _findWan(interfaceDump, wanNetworks) {
    const all = this._listWan(interfaceDump, wanNetworks);
    const ipv4 = all.filter((iface) => iface.proto !== 'dhcpv6');
    const rank = (iface) => [isTunnel(iface) ? 1 : 0, isOnline(iface) ? 0 : 1, iface.interface === 'wan' ? 0 : 1, iface.metric || 0];
    return (ipv4.length > 0 ? ipv4 : all).sort((a, b) => {
      const [ra, rb] = [rank(a), rank(b)];
      return ra.map((value, i) => value - rb[i]).find((difference) => difference !== 0) || 0;
    })[0] || {};
  }

  _parseNetDevs(output) {
    const devices = {};
    for (const line of (output || '').trim().split('\n')) {
      const [name, mac, speed, duplex] = line.split('|');
      if (name && mac !== undefined) {
        devices[name] = {
          macAddress: mac ? mac.toUpperCase() : null,
          speed: Number(speed) > 0 ? Number(speed) : null,
          duplex: duplex || null,
        };
      }
    }
    return devices;
  }

  /**
   * @returns {Map<string, number>|null} Active connections per lowercase MAC, or null if not read.
   */
  _parseConntrack(output, neighOutput) {
    if (!output || !output.trim()) return null;
    const ipToMac = new Map();
    for (const line of (neighOutput || '').split('\n')) {
      const match = line.match(/^(\S+) .*lladdr ([0-9a-fA-F:]{17})/);
      if (match) ipToMac.set(normalizeIp(match[1]), match[2].toLowerCase());
    }
    const connections = new Map();
    for (const line of output.trim().split('\n')) {
      const [ip, count] = line.split(' ');
      const mac = ip && ipToMac.get(normalizeIp(ip));
      if (mac) connections.set(mac, (connections.get(mac) || 0) + (Number(count) || 0));
    }
    return connections;
  }

  async _buildRouterInfoObject({
    timestamp, system, wan, interfaceDump, tempOutput, cpuOutput, cpuFreqOutput, cpuMaxFreq, trafficStats, radioInfos, disabledRadios, ifaceToRadio, ifaceToNetwork,
    staticSystem, staticIp, staticMac, uniqueId, staticWan,
    isDhcpServer, isFirewall, isAp, totalMemory, totalMemoryMB, portToBridge, bridgeVlanOutput,
    uciNetwork,
  }) {
    const wanIp = wan['ipv4-address']?.[0]?.address || staticWan?.ipAddress || null;
    const wanMac = wan?.macaddr || staticWan?.macAddress || null;
    const wanProto = wan?.proto || staticWan?.protocol || null;
    const wanDns = wan['dns-server'] || staticWan?.dnsServers || null;
    const wanGateway = wan?.route?.[0]?.nexthop || staticWan?.gateway || null;
    const isInternetRouter = this.#isInternetRouter;

    let temperature = null;
    if (tempOutput) {
      const tempVal = parseInt(tempOutput.trim(), 10);
      if (!Number.isNaN(tempVal)) {
        temperature = tempVal / 1000;
      }
    }

    let cpuUsage = null;
    if (cpuOutput) {
      const lines = cpuOutput.trim().split('\n');
      const cpuLine = lines.find((l) => l.startsWith('cpu '));
      if (cpuLine) {
        const parts = cpuLine.trim().split(/\s+/);
        const user = parseInt(parts[1], 10) || 0;
        const nice = parseInt(parts[2], 10) || 0;
        const systemVal = parseInt(parts[3], 10) || 0;
        const idle = parseInt(parts[4], 10) || 0;
        const iowait = parseInt(parts[5], 10) || 0;
        const irq = parseInt(parts[6], 10) || 0;
        const softirq = parseInt(parts[7], 10) || 0;
        const steal = parseInt(parts[8], 10) || 0;
        const totalIdle = idle;
        const total = idle + iowait + user + nice + systemVal + irq + softirq + steal;
        if (this.#cpuStatsCache) {
          const prev = this.#cpuStatsCache;
          const totalDiff = total - prev.total;
          const idleDiff = totalIdle - prev.totalIdle;
          if (totalDiff > 0) {
            cpuUsage = Math.round(((totalDiff - idleDiff) / totalDiff) * 100);
          }
        }
        this.#cpuStatsCache = { total, totalIdle };
      }
    }

    const cpuFreq = [];
    if (cpuFreqOutput) {
      const lines = cpuFreqOutput.trim().split('\n');
      for (const line of lines) {
        const val = parseInt(line.trim(), 10);
        if (!Number.isNaN(val)) {
          cpuFreq.push(Math.round(val / 1000));
        }
      }
    }

    let cpuScaling = null;
    if (cpuFreq.length > 0 && cpuMaxFreq.length > 0) {
      let totalRatio = 0;
      let count = 0;
      for (let i = 0; i < cpuFreq.length; i++) {
        const maxFreq = cpuMaxFreq[i] || cpuMaxFreq[0];
        if (maxFreq > 0) {
          totalRatio += cpuFreq[i] / maxFreq;
          count++;
        }
      }
      if (count > 0) {
        cpuScaling = Math.round((totalRatio / count) * 100);
      }
    }

    let memoryUsage = null;
    if (system?.memory?.total) {
      const used = system.memory.total - (system.memory.available || system.memory.free || 0);
      memoryUsage = Math.round((used / system.memory.total) * 100);
    }

    const radioGroups = new Map();
    const getRadioGroup = (name) => {
      if (!radioGroups.has(name)) {
        radioGroups.set(name, {
          radio: name,
          channel: null,
          country: null,
          frequency: null,
          tx_power: null,
          noise: null,
          snr: null,
          bitrate: null,
          _snrSum: 0,
          _snrCount: 0,
          _bitrateSum: 0,
          _bitrateCount: 0,
          interfaces: [],
        });
      }
      return radioGroups.get(name);
    };

    for (const r of radioInfos) {
      const radioName = ifaceToRadio.get(r.device) || 'unknown';
      const group = getRadioGroup(radioName);

      if (r.channel != null) group.channel = r.channel;
      if (r.country) group.country = r.country;
      if (r.frequency != null) group.frequency = r.frequency;
      if (r.txpower != null) group.txPower = r.txpower;
      if (r.noise != null) group.noise = r.noise;
    }

    for (const r of radioInfos) {
      const radioName = ifaceToRadio.get(r.device) || 'unknown';
      const group = getRadioGroup(radioName);

      const noise = (typeof r.noise === 'number') ? r.noise : group.noise;
      const snr = (typeof r.signal === 'number' && typeof noise === 'number') ? r.signal - noise : null;

      if (snr !== null) {
        group._snrSum += snr;
        group._snrCount += 1;
      }

      if (typeof r.bitrate === 'number') {
        group._bitrateSum += r.bitrate;
        group._bitrateCount += 1;
      }

      group.interfaces.push({
        interface: r.device,
        ssid: r.ssid,
        bssid: r.bssid,
        mode: r.mode,
        signal: r.signal ?? null,
        snr,
        bitrate: r.bitrate ?? null,
        clientCount: r.clientCount || 0,
        connectedDevices: r.connectedDevices || [],
        disabled: false,
        network: ifaceToNetwork ? (ifaceToNetwork.get(r.device) || null) : null,
        bridge: portToBridge ? (portToBridge.get(r.device) || null) : null,
      });
      group.clientCount = (group.clientCount || 0) + (r.clientCount || 0);
    }

    for (const d of disabledRadios) {
      const group = getRadioGroup(d.radio);
      group.band = d.band;
      group.interfaces.push({
        interface: d.interface,
        ssid: d.ssid,
        mode: d.mode,
        disabled: true,
        bssid: null,
        signal: null,
        snr: null,
        bitrate: null,
        clientCount: 0,
        connectedDevices: [],
        network: d.network,
        bridge: portToBridge.get(d.interface) || null,
      });
    }

    for (const group of radioGroups.values()) {
      if (group._snrCount > 0) {
        group.snr = Math.round(group._snrSum / group._snrCount);
      }
      delete group._snrSum;
      delete group._snrCount;

      if (group._bitrateCount > 0) {
        group.bitrate = Math.round(group._bitrateSum / group._bitrateCount);
      }
      delete group._bitrateSum;
      delete group._bitrateCount;
    }

    const wifi = Array.from(radioGroups.values());
    const networks = this._parseNetworks(interfaceDump, portToBridge, wifi, bridgeVlanOutput, uciNetwork);

    return {
      uniqueId,
      ip: staticIp,
      mac: staticMac,
      isInternetRouter,
      isDhcpServer,
      isFirewall,
      isAp,
      totalClientCount: 0,
      model: staticSystem.model,
      firmwareVersion: staticSystem.firmwareVersion,
      luciVersion: staticSystem.luciVersion,
      architecture: staticSystem.architecture,
      kernelVersion: staticSystem.kernelVersion,
      hostname: staticSystem.hostname || system?.hostname,
      uptime: system?.uptime,
      localtime: system?.localtime ? new Date(system.localtime * 1000) : undefined,
      timestamp,
      loadAverage: system?.load,
      temperature,
      cpuUsage,
      cpuFreq,
      cpuScaling,
      totalMemory: totalMemory || system?.memory?.total || null,
      totalMemoryMB: totalMemoryMB || (system?.memory?.total ? Math.round(system.memory.total / 1048576).toString() : null),
      memory: {
        free: system?.memory?.free,
        available: system?.memory?.available,
        usage: memoryUsage,
      },
      wan: {
        up: wan?.up,
        uptime: wan?.uptime,
        interface: wan?.l3_device || wan?.device || null,
        ipAddress: wanIp,
        macAddress: wanMac?.toUpperCase() || null,
        protocol: wanProto,
        gateway: wanGateway,
        dnsServers: wanDns,
        stats: trafficStats ? (trafficStats.get(wan.l3_device || wan.device) || null) : null,
        bridge: (portToBridge && wan.device) ? (portToBridge.get(wan.device) || null) : (staticWan?.bridge || null),
      },
      networks,
      wifi,
    };
  }

  _parseLanInfo({
    staticLanInfo, gatewayMac, gatewayIface, fdbOutput = '', portToBridge, brPortsOutput = '', brctlOutput = '', interfaceDump, trafficStats,
    wifiInterfaces = [], wanInterfaces = [], networks = {},
  }) {
    const bridgeFdbMap = new Map();
    const bridgeMasterMap = new Map();
    const excludedDevices = new Set([...wifiInterfaces, ...wanInterfaces]);

    const p2b = portToBridge || new Map();

    const bridgeToPorts = new Map();
    for (const [port, bridge] of p2b) {
      if (!bridgeToPorts.has(bridge)) bridgeToPorts.set(bridge, []);
      bridgeToPorts.get(bridge).push(port);
    }

    const deviceToNetworks = new Map();
    if (networks) {
      for (const [netName, netInfo] of Object.entries(networks)) {
        const mapDev = (d) => {
          if (!d) return;
          if (!deviceToNetworks.has(d)) deviceToNetworks.set(d, []);
          if (!deviceToNetworks.get(d).includes(netName)) deviceToNetworks.get(d).push(netName);
          if (d.includes('.')) {
            const base = d.split('.')[0];
            if (!deviceToNetworks.has(base)) deviceToNetworks.set(base, []);
            if (!deviceToNetworks.get(base).includes(netName)) deviceToNetworks.get(base).push(netName);
          }
        };
        mapDev(netInfo.device);
        mapDev(netInfo.l3Device);

        if (netInfo.ports) {
          for (const port of netInfo.ports) {
            if (!deviceToNetworks.has(port)) deviceToNetworks.set(port, []);
            if (!deviceToNetworks.get(port).includes(netName)) deviceToNetworks.get(port).push(netName);
          }
        }
      }
    }

    const lines = fdbOutput.trim().split('\n');
    for (const line of lines) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 3) {
        const mac = parts[0];
        if (mac.includes(':')) {
          const firstByte = parseInt(mac.substring(0, 2), 16);
          if (!Number.isNaN(firstByte) && (firstByte & 1) === 1) continue;

          const devIdx = parts.indexOf('dev');
          const masterIdx = parts.indexOf('master');
          if (!line.includes('self') && !line.includes('permanent')) {
            if (devIdx !== -1 && devIdx + 1 < parts.length) {
              const devName = parts[devIdx + 1];
              if (!bridgeFdbMap.has(devName)) bridgeFdbMap.set(devName, new Set());
              bridgeFdbMap.get(devName).add(mac.toUpperCase());
            }
            if (masterIdx !== -1 && masterIdx + 1 < parts.length) {
              const masterName = parts[masterIdx + 1];
              if (!bridgeMasterMap.has(masterName)) bridgeMasterMap.set(masterName, new Set());
              bridgeMasterMap.get(masterName).add(mac.toUpperCase());
            }
          }
        }
      }
    }

    const portMap = new Map(); // bridge -> portNo -> iface
    const portLines = brPortsOutput.trim().split('\n');
    for (const line of portLines) {
      // /sys/class/net/br-lan/brif/lan1/port_no:1
      const match = line.match(/\/sys\/class\/net\/([^/]+)\/brif\/([^/]+)\/port_no:(.+)$/);
      if (match) {
        const br = match[1];
        const iface = match[2];
        const portNo = Number(match[3].trim());
        if (!Number.isNaN(portNo)) {
          if (!portMap.has(br)) portMap.set(br, new Map());
          portMap.get(br).set(portNo, iface);
        }
      }
    }

    const brParts = brctlOutput.split('BR:');
    for (const part of brParts) {
      const brLines = part.trim().split('\n');
      if (brLines.length > 1) {
        const brPath = brLines[0].trim();
        const brName = brPath.split('/').pop();
        const brPortMap = portMap.get(brName);

        for (let i = 1; i < brLines.length; i++) {
          const parts = brLines[i].trim().split(/\s+/);
          if (parts.length >= 3) {
            const port = parseInt(parts[0], 10);
            const mac = parts[1];
            const firstByte = parseInt(mac.substring(0, 2), 16);
            if (!Number.isNaN(firstByte) && (firstByte & 1) === 1) continue;

            const isLocal = parts[2];
            if (isLocal === 'no') {
              if (!bridgeMasterMap.has(brName)) bridgeMasterMap.set(brName, new Set());
              bridgeMasterMap.get(brName).add(mac.toUpperCase());

              if (brPortMap && brPortMap.has(port)) {
                const devName = brPortMap.get(port);
                if (!bridgeFdbMap.has(devName)) bridgeFdbMap.set(devName, new Set());
                bridgeFdbMap.get(devName).add(mac.toUpperCase());
              }
            }
          }
        }
      }
    }

    const result = {};
    const allDevices = Object.keys(staticLanInfo || {});

    const assignedMacs = new Set();
    for (const [devName, macs] of bridgeFdbMap) {
      if (!bridgeMasterMap.has(devName)) {
        for (const mac of macs) assignedMacs.add(mac);
      }
    }

    for (const deviceName of allDevices) {
      if (excludedDevices.has(deviceName)) continue;
      const staticData = staticLanInfo[deviceName];

      const deviceData = {
        type: (() => {
          if (deviceName.startsWith('eth') || deviceName.startsWith('lan')) return 'ethernet';
          if (deviceName.startsWith('br-')) return 'bridge';
          return 'other';
        })(),
        stats: {
          rxBytes: null,
          txBytes: null,
          rxPackets: null,
          txPackets: null,
        },
        macAddress: staticData.macAddress,
        speed: staticData.speed,
        duplex: staticData.duplex,
        group: 'internal',
        network: deviceToNetworks.get(deviceName) || null,
        connectedDevices: [],
        clientCount: 0,
        bridge: null,
        ipAddresses: [],
        ip6Addresses: [],
      };

      if (p2b.has(deviceName)) {
        deviceData.bridge = p2b.get(deviceName);
      }

      if (deviceData.type === 'bridge' && !deviceData.network) {
        const ports = bridgeToPorts.get(deviceName);
        if (ports) {
          const nets = new Set();
          for (const port of ports) {
            const portNets = deviceToNetworks.get(port);
            if (portNets) {
              for (const net of portNets) nets.add(net);
            }
          }
          if (nets.size > 0) {
            deviceData.network = Array.from(nets).sort();
          }
        }
      }

      const stats = trafficStats ? trafficStats.get(deviceName) : null;
      if (stats) {
        deviceData.stats = {
          rxBytes: stats.rxBytes,
          txBytes: stats.txBytes,
          rxPackets: stats.rxPackets,
          txPackets: stats.txPackets,
        };
      }

      if (bridgeFdbMap.has(deviceName)) {
        const macs = Array.from(bridgeFdbMap.get(deviceName)).sort();
        deviceData.connectedDevices = macs;
        deviceData.clientCount = macs.length;
      } else if (bridgeMasterMap.has(deviceName)) {
        const macs = Array.from(bridgeMasterMap.get(deviceName)).sort();
        const filteredMacs = macs.filter((m) => !assignedMacs.has(m));
        deviceData.connectedDevices = filteredMacs;
        deviceData.clientCount = filteredMacs.length;
      }

      if (deviceData.type === 'bridge') {
        deviceData.group = 'bridge';
      } else if (deviceName === 'lo') {
        deviceData.group = 'internal';
      } else if ((gatewayIface && deviceName === gatewayIface)
        || (gatewayMac && deviceData.connectedDevices && deviceData.connectedDevices.includes(gatewayMac))) {
        deviceData.group = 'uplink';
      } else if (deviceData.type === 'ethernet' || deviceData.type === 'other') {
        deviceData.group = 'port';
      }

      result[deviceName] = deviceData;
    }

    if (interfaceDump && interfaceDump.interface) {
      for (const iface of interfaceDump.interface) {
        if (iface.device && result[iface.device]) {
          const dev = result[iface.device];
          if (iface['ipv4-address']) {
            dev.ipAddresses.push(...iface['ipv4-address'].map((a) => `${a.address}/${a.mask}`));
          }
          if (iface['ipv6-address']) {
            dev.ip6Addresses.push(...iface['ipv6-address'].map((a) => `${a.address}/${a.mask}`));
          }
        }
      }
    }

    const groupedResult = {};
    Object.keys(result).sort().forEach((key) => {
      const dev = result[key];
      const group = dev.group || 'other';
      delete dev.group;
      if (!groupedResult[group]) {
        groupedResult[group] = { clientCount: 0 };
      }
      groupedResult[group][key] = dev;
      if (dev.clientCount) {
        groupedResult[group].clientCount += dev.clientCount;
      }
    });

    return groupedResult;
  }

  _parseHosts(hostsContent) {
    const hostsMap = new Map();
    try {
      const lines = (hostsContent || '').toString().trim().split('\n');
      for (const line of lines) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 2 && !line.trim().startsWith('#')) {
          const ip = parts[0];
          const name = parts[1];
          if (ip && name) hostsMap.set(ip, name);
        }
      }
    } catch (e) { }
    return hostsMap;
  }

  _parseDhcpLeases(leaseContent) {
    const leaseMap = new Map();
    try {
      const lines = (leaseContent || '').toString().trim().split('\n').filter((l) => l.trim());
      for (const line of lines) {
        const parts = line.trim().split(/\s+/).filter((p) => p);
        if (parts.length >= 4) {
          const mac = parts[1].toLowerCase();
          const ip = parts[2];
          const name = parts[3] !== '*' ? parts[3] : 'unknown';

          if (!leaseMap.has(mac)) {
            leaseMap.set(mac, { name, ip });
          } else if (name !== 'unknown') {
            const entry = leaseMap.get(mac);
            if (entry.name === 'unknown') {
              entry.name = name;
              entry.ip = ip;
            }
          }
        }
      }
    } catch (e) {
    }
    return leaseMap;
  }

  _processWirelessClientData(iface, info, clientsData, seenThisRun, leaseMap, hostsMap, wifiInterfaceSsidMap, wifiInterfaceFreqMap) {
    if (info && info.ssid) {
      wifiInterfaceSsidMap.set(iface, info.ssid);
    }
    if (info && info.frequency) {
      wifiInterfaceFreqMap.set(iface, info.frequency);
    }

    if (clientsData && clientsData.results) {
      for (const client of clientsData.results) {
        const macLower = client.mac.toLowerCase();
        const entry = seenThisRun.get(macLower);
        if (entry) {
          entry.source = entry.source.includes('iwinfo') ? entry.source : `${entry.source}+iwinfo`;
          entry.interface = iface;
          entry.signal = client.signal ?? null;
          entry.noise = client.noise ?? null;
          entry.snr = (client.signal != null && client.noise != null) ? (client.signal - client.noise) : null;
          entry.inactiveTime = client.inactive ?? null;
          entry.rxRate = client.rx?.rate ?? null;
          entry.rxMcs = client.rx?.mcs ?? null;
          entry.rxChannelWidth = client.rx?.mhz ?? null;
          entry.rxPackets = client.rx?.packets ?? null;
          entry.txRate = client.tx?.rate ?? null;
          entry.txMcs = client.tx?.mcs ?? null;
          entry.txChannelWidth = client.tx?.mhz ?? null;
          entry.txPackets = client.tx?.packets ?? null;
          entry.txShortGi = client.tx?.short_gi ?? null;
        } else {
          const leaseInfo = leaseMap.get(macLower);
          let name = leaseInfo?.name || 'unknown';
          const ip = leaseInfo?.ip || 'unknown';
          if (name === 'unknown' && ip !== 'unknown' && hostsMap) {
            name = hostsMap.get(ip) || 'unknown';
          }
          seenThisRun.set(macLower, {
            mac: client.mac,
            ip,
            name,
            source: 'iwinfo',
            interface: iface,
            signal: client.signal ?? null,
            noise: client.noise ?? null,
            snr: (client.signal != null && client.noise != null) ? (client.signal - client.noise) : null,
            inactiveTime: client.inactive ?? null,
            rxRate: client.rx?.rate ?? null,
            rxMcs: client.rx?.mcs ?? null,
            rxChannelWidth: client.rx?.mhz ?? null,
            rxPackets: client.rx?.packets ?? null,
            txRate: client.tx?.rate ?? null,
            txMcs: client.tx?.mcs ?? null,
            txChannelWidth: client.tx?.mhz ?? null,
            txPackets: client.tx?.packets ?? null,
            txShortGi: client.tx?.short_gi ?? null,
          });
        }
      }
    }
  }

  _parseArpTable(neighContent, arpContent, seenThisRun, leaseMap, hostsMap) {
    let usedNeigh = false;
    const best = new Map(); // MAC -> { rank, mac, ip, iface }
    for (const line of (neighContent || '').trim().split('\n')) {
      const parts = line.trim().split(/\s+/);
      const mac = parts.includes('lladdr') && parts[parts.indexOf('lladdr') + 1];
      if (!mac) continue;
      usedNeigh = true;
      const ip = parts[0];
      const rank = ARP_STATES.indexOf(parts[parts.length - 1].toUpperCase());
      if (ip.includes(':') || rank < 0 || mac === '00:00:00:00:00:00') continue;

      const macLower = mac.toLowerCase();
      const current = best.get(macLower);
      const isBetter = !current || rank < current.rank || (rank === current.rank && current.ip !== leaseMap.get(macLower)?.ip);
      if (isBetter) {
        best.set(macLower, {
          rank, mac, ip, iface: parts.includes('dev') ? parts[parts.indexOf('dev') + 1] : 'unknown',
        });
      }
    }

    for (const [macLower, {
      rank, mac, ip, iface,
    }] of best) {
      const arpState = ARP_STATES[rank];
      const entry = seenThisRun.get(macLower);
      if (entry) {
        entry.ip = ip;
        entry.source = entry.source.includes('arp') ? entry.source : `${entry.source}+arp`;
        entry.arpState = arpState;
      } else {
        const leaseName = leaseMap.get(macLower)?.name || 'unknown';
        const name = leaseName === 'unknown' ? hostsMap?.get(ip) || 'unknown' : leaseName;
        seenThisRun.set(macLower, {
          mac, ip, name, source: 'arp', interface: iface, arpState,
        });
      }
    }

    if (usedNeigh) return;

    if (arpContent) {
      const lines = arpContent.trim().split('\n').slice(1);
      for (const line of lines) {
        const parts = line.trim().split(/\s+/).filter((p) => p);
        if (parts.length >= 4 && parts[3] !== '00:00:00:00:00:00') {
          const ip = parts[0];
          const macLower = parts[3].toLowerCase();
          const entry = seenThisRun.get(macLower);
          if (entry) {
            entry.ip = ip;
            entry.source = entry.source.includes('arp') ? entry.source : `${entry.source}+arp`;
          } else {
            const leaseInfo = leaseMap.get(macLower);
            let name = leaseInfo?.name || 'unknown';
            if (name === 'unknown' && hostsMap) {
              name = hostsMap.get(ip) || 'unknown';
            }
            seenThisRun.set(macLower, {
              mac: parts[3],
              ip,
              name,
              source: 'arp',
              interface: parts[5] || 'unknown',
            });
          }
        }
      }
    }
  }

  /**
   * @returns {Map<string, {rxBytes: number, txBytes: number}>|null} Totals per lowercase MAC, or null if not read.
   */
  _parseNlbwmonData(nlbwOutput) {
    const { columns, data } = parseJson(nlbwOutput);
    if (!Array.isArray(columns) || !Array.isArray(data)) return null;
    const [mac, rx, tx] = ['mac', 'rx_bytes', 'tx_bytes'].map((name) => columns.indexOf(name));
    if (mac < 0 || rx < 0 || tx < 0) return null;
    return new Map(data.filter((row) => row[mac]).map((row) => [
      row[mac].toLowerCase(), { rxBytes: Number(row[rx]) || 0, txBytes: Number(row[tx]) || 0 },
    ]));
  }

  _parseFdbForDevices(fdbOutput, brctlOutput) {
    const fdbMap = new Map();
    if (fdbOutput) {
      const lines = fdbOutput.trim().split('\n');
      for (const line of lines) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 3) {
          const mac = parts[0];
          if (mac.includes(':') && !line.includes('00:00:00:00:00:00')) {
            const devIdx = parts.indexOf('dev');
            let iface = null;
            if (devIdx !== -1 && devIdx + 1 < parts.length) {
              iface = parts[devIdx + 1];
            }
            fdbMap.set(mac.toLowerCase(), iface);
          }
        }
      }
    }
    if (brctlOutput) {
      const matches = brctlOutput.matchAll(/^\s*\d+\s+([0-9a-fA-F:]+)\s+no/gm);
      for (const match of matches) {
        fdbMap.set(match[1].toLowerCase(), null);
      }
    }
    return fdbMap;
  }

  _updateDeviceCacheAndBuildList(seenThisRun, now, wifiInterfaceSsidMap, wifiInterfaceFreqMap, fdbMacs, wifiInterfaces) {
    const isFirstPoll = !this.#hasPolled;
    this.#hasPolled = true;
    for (const [mac, device] of seenThisRun) {
      const existing = this.#deviceCache.get(mac);

      const isArpStale = device.arpState === 'STALE';
      const isWifi = device.source.includes('iwinfo');
      const isFdbPresent = fdbMacs && fdbMacs.has(mac);
      const fdbInterface = fdbMacs ? fdbMacs.get(mac) : undefined;

      let isActive = true;
      if (isArpStale && !isWifi) {
        if (this.#pingCheck && !isFirstPoll) {
          isActive = false;
        } else if (!isFdbPresent) {
          isActive = false;
        } else if (wifiInterfaces && fdbInterface && wifiInterfaces.includes(fdbInterface)) {
          isActive = false;
        }
      }

      if (existing && existing.source.includes('iwinfo') && !isWifi && !isFdbPresent) {
        isActive = false;
        device.source = existing.source;
      }

      if (device.arpState === 'REACHABLE') device.reachableAt = now;
      if (isWifi) device.wifiSeenAt = now;

      // hostapd can list a client for 300 s after it left, so for tracked devices the last contact counts
      let seenAt = now;
      const canPing = [device.ip, existing?.ip].some(isKnownIp) || existing?.answersPing;
      if (isWifi && !isFirstPoll && canPing && this.#pingCheck && OpenWRTRouter.#offlineTTLs.has(mac.toUpperCase())) {
        const inactive = device.inactiveTime || 0;
        if (device.arpState !== 'REACHABLE' || inactive < REACHABLE_MARGIN) seenAt = now - inactive;
      }

      if (existing) {
        if (device.ip === 'unknown' && existing.ip && existing.ip !== 'unknown') {
          device.ip = existing.ip;
        }

        if (isActive) {
          Object.assign(existing, device, { lastSeen: Math.min(now, Math.max(existing.lastSeen, seenAt)) });
        } else {
          Object.assign(existing, device);
        }

        if (device.name !== 'unknown' && existing.name === 'unknown') {
          existing.name = device.name;
        }
      } else if (isActive) {
        this.#deviceCache.set(mac, {
          ...device,
          firstSeen: now,
          lastSeen: seenAt,
        });
      }
    }

    const resultList = [];
    const pings = []; // { device, ip, expiresAt }
    for (const [mac, device] of this.#deviceCache.entries()) {
      const trackedTTL = OpenWRTRouter.#offlineTTLs.get(mac.toUpperCase());
      const ttl = Math.max(trackedTTL || this.#deviceCacheTTL, this.#deviceCacheTTL * 0.4);
      if (now - device.lastSeen < ttl * 1000) {
        // The WiFi data stays after a client left, while the router still sees it on the network
        const isWifi = now - device.wifiSeenAt < ttl * 1000;

        const resultDevice = {
          routerId: this.#staticRouterInfo?.uniqueId,
          routerName: this.#staticRouterInfo?.hostname,
          ip: device.ip,
          mac: device.mac.toUpperCase(),
          name: device.name,
          onlineSince: device.firstSeen,
          onlineForSeconds: Math.floor((now - device.firstSeen) / 1000),
          lastSeen: device.lastSeen,
          reachableAt: device.arpState ? device.reachableAt || 0 : null, // null: no neighbour states
          deviceTimestamp: device.trafficTimestamp || null, // of the traffic counters
          source: device.source,
          interface: device.interface,
          linkSpeed: null,
          connectedVia: isWifi ? 'wifi' : 'unknown',
          wifi: null,
          traffic: null,
          network: null,
          bridge: null,
          port: null,
        };

        if (isWifi) {
          resultDevice.wifi = {
            seenAt: device.wifiSeenAt,
            ssid: wifiInterfaceSsidMap.get(device.interface) || null,
            frequency: wifiInterfaceFreqMap.get(device.interface) || null,
            signal: device.signal ?? null,
            noise: device.noise ?? null,
            snr: device.snr ?? null,
            inactiveTime: device.inactiveTime ?? null,
            rxRate: device.rxRate ?? null,
            rxMcs: device.rxMcs ?? null,
            rxChannelWidth: device.rxChannelWidth ?? null,
            rxPackets: device.rxPackets ?? null,
            txRate: device.txRate ?? null,
            txMcs: device.txMcs ?? null,
            txChannelWidth: device.txChannelWidth ?? null,
            txPackets: device.txPackets ?? null,
            txShortGi: device.txShortGi ?? null,
          };
          if (device.rxRate) {
            resultDevice.linkSpeed = Math.round(device.rxRate / 1000);
          }
        }

        resultDevice.traffic = {
          rxBytes: device.rxBytes ?? null,
          txBytes: device.txBytes ?? null,
          connections: device.connections ?? null,
        };

        resultList.push(resultDevice);

        if (this.#pingCheck) {
          // In time for a ping before the poll at which the device would expire
          const quietLimit = Math.min(25, ttl - this.#deviceCacheTTL * 0.3) * 1000;
          const isAssociated = device.wifiSeenAt === now;
          let { ip } = device;
          let quietTime = now - device.lastSeen;
          if (!isKnownIp(ip) && isAssociated && trackedTTL) {
            ip = OpenWRTRouter.#persistentMacCache[mac.toUpperCase()]?.ip; // reported by another router
            quietTime = Math.max(quietTime, device.inactiveTime || 0);
          }
          if (quietTime > quietLimit && isKnownIp(ip)) pings.push({ device, ip, expiresAt: device.lastSeen + ttl * 1000 });
        }
      } else {
        this.#deviceCache.delete(mac);
      }
    }

    if (pings.length > 0) {
      this._pingDevices(pings.sort((a, b) => a.expiresAt - b.expiresAt).slice(0, MAX_PINGS_PER_POLL)).catch(() => { });
    }

    const ipToNumber = (ip) => {
      if (typeof ip !== 'string' || ip === 'unknown') {
        return Infinity;
      }
      return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0);
    };

    resultList.sort((a, b) => ipToNumber(a.ip) - ipToNumber(b.ip));

    return resultList;
  }

  /**
   * Marks the devices that answer as seen.
   * @param {Array<{device: object, ip: string}>} targets
   */
  async _pingDevices(targets) {
    const pings = targets.map(({ ip }) => `{ ping -c 1 -W 1 ${ip} >/dev/null 2>&1 && echo "PONG ${ip}"; } &`).join(' ');
    const output = await this._execSsh(`${pings} wait; ip neigh`);
    const now = Date.now();
    for (const { device, ip } of targets) {
      // Another device can have taken over the address
      if (!output.includes(`PONG ${ip}\n`) || findNeighMac(output, ip) !== device.mac.toUpperCase()) continue;
      device.lastSeen = now;
      device.reachableAt = now;
      device.answersPing = true;
    }
  }

  _parseProcNetDev(output) {
    const stats = new Map();
    if (!output) return stats;
    const lines = output.split('\n');
    for (const line of lines) {
      if (line.includes(':')) {
        const [iface, data] = line.split(':');
        const values = data.trim().split(/\s+/);
        if (values.length >= 12) {
          stats.set(iface.trim(), {
            rxBytes: parseInt(values[0], 10),
            rxPackets: parseInt(values[1], 10),
            rxErrors: parseInt(values[2], 10),
            rxDrops: parseInt(values[3], 10),
            txBytes: parseInt(values[8], 10),
            txPackets: parseInt(values[9], 10),
            txErrors: parseInt(values[10], 10),
            txDrops: parseInt(values[11], 10),
          });
        }
      }
    }
    return stats;
  }

  _enrichDevicesWithLanInfo(devices, lanInfo) {
    if (!devices || !lanInfo) return;

    const ipToLong = (ip) => {
      if (!ip || ip === 'unknown') return 0;
      const parts = ip.split('.');
      if (parts.length !== 4) return 0;
      return ((parseInt(parts[0], 10) << 24) | (parseInt(parts[1], 10) << 16) | (parseInt(parts[2], 10) << 8) | parseInt(parts[3], 10)) >>> 0;
    };

    const inSubnet = (ip, netIp, mask) => {
      const ipL = ipToLong(ip);
      const netIpL = ipToLong(netIp);
      let maskL = 0;
      if (typeof mask === 'number') {
        maskL = -1 << (32 - mask);
      } else if (typeof mask === 'string' && mask.includes('.')) {
        maskL = ipToLong(mask);
      } else {
        maskL = -1 << (32 - parseInt(mask, 10));
      }
      return (ipL & maskL) === (netIpL & maskL);
    };

    const macMap = new Map();
    const wifiNetworkMap = new Map();
    const wifiBridgeMap = new Map();

    if (lanInfo.wifi) {
      for (const radio of lanInfo.wifi) {
        if (radio.interfaces) {
          for (const iface of radio.interfaces) {
            if (iface.interface && iface.network) {
              wifiNetworkMap.set(iface.interface, iface.network);
            }
            if (iface.interface && iface.bridge) {
              wifiBridgeMap.set(iface.interface, iface.bridge);
            }
          }
        }
      }
    }

    const processGroup = (groupName, group) => {
      if (!group) return;
      for (const [ifaceName, ifaceData] of Object.entries(group)) {
        if (ifaceName === 'clientCount') continue;
        if (ifaceData.connectedDevices && Array.isArray(ifaceData.connectedDevices)) {
          let effectiveGroup = groupName;
          if (groupName === 'port' && ifaceData.connectedDevices.length > 1) {
            effectiveGroup = 'shared-port';
          }
          for (const mac of ifaceData.connectedDevices) {
            macMap.set(mac, {
              interface: ifaceName,
              speed: ifaceData.speed,
              group: effectiveGroup,
              network: ifaceData.network,
              bridge: ifaceData.bridge,
            });
          }
        }
      }
    };

    processGroup('bridge', lanInfo.bridge);
    processGroup('uplink', lanInfo.uplink);
    processGroup('port', lanInfo.port);

    for (const device of devices) {
      if (device.wifi) {
        const net = wifiNetworkMap.get(device.interface);
        if (net) {
          device.network = net;
        }
        const br = wifiBridgeMap.get(device.interface);
        if (br) {
          device.bridge = br;
        }
        device.port = device.wifi.ssid;
      } else {
        const info = macMap.get(device.mac);
        if (info) {
          device.interface = info.interface;
          device.connectedVia = info.group;
          if (info.speed) {
            device.linkSpeed = info.speed;
          }
          if (info.network) {
            device.network = info.network;
          }
          if (info.bridge) {
            device.bridge = info.bridge;
          }
          if (!device.bridge && info.group === 'bridge') {
            device.bridge = info.interface;
          }
          if (info.group === 'port' || info.group === 'shared-port') {
            device.port = info.interface;
          }
        }
      }

      if (device.connectedVia === 'unknown' && lanInfo.wanInterfaces && lanInfo.wanInterfaces.includes(device.interface)) {
        device.connectedVia = 'uplink';
      }

      if ((!device.network || device.network.length === 0) && device.ip && device.ip !== 'unknown' && lanInfo.networks) {
        const matchedNetworks = [];
        for (const [netName, netInfo] of Object.entries(lanInfo.networks)) {
          if (netInfo.ipAddress && netInfo.mask) {
            if (inSubnet(device.ip, netInfo.ipAddress, netInfo.mask)) {
              matchedNetworks.push(netName);
            }
          }
        }
        if (matchedNetworks.length > 0) {
          device.network = matchedNetworks;
        }
      }

      if (device.ip && device.ip !== 'unknown' && Array.isArray(device.network) && device.network.length > 1 && lanInfo.networks) {
        const matching = device.network.filter((netName) => {
          const net = lanInfo.networks[netName];
          if (net && net.ipAddress && net.mask) {
            return inSubnet(device.ip, net.ipAddress, net.mask);
          }
          return false;
        });
        if (matching.length > 0) {
          device.network = matching;
        }
      }

      if (device.network && this.#staticRouterInfo?.networkToZone) {
        const zones = new Set();
        const networks = Array.isArray(device.network) ? device.network : [device.network];
        for (const net of networks) {
          const zone = this.#staticRouterInfo.networkToZone[net];
          if (zone) zones.add(zone);
        }
        if (zones.size > 0) {
          device.firewallZones = Array.from(zones).sort();
          device.firewallZone = device.firewallZones[0];
        }
      }
    }
  }

  _parseNetworks(interfaceDump, portToBridge, wifi, bridgeVlanOutput, uciNetwork) {
    const networks = {};
    if (!interfaceDump || !interfaceDump.interface) return networks;

    const bridgeToPorts = new Map();
    if (portToBridge) {
      for (const [port, bridge] of portToBridge) {
        if (!bridgeToPorts.has(bridge)) bridgeToPorts.set(bridge, []);
        bridgeToPorts.get(bridge).push(port);
      }
    }

    const portVlans = new Map();
    if (bridgeVlanOutput) {
      const lines = bridgeVlanOutput.split('\n');
      let currentPort = null;
      for (const line of lines) {
        if (!line.trim() || line.startsWith('port')) continue;
        const isContinuation = line.startsWith('\t') || line.startsWith('    ');
        const parts = line.trim().split(/\s+/);

        let vlanIdStr;
        if (!isContinuation) {
          currentPort = parts[0];
          vlanIdStr = parts[1];
        } else {
          vlanIdStr = parts[0];
        }

        if (currentPort && vlanIdStr) {
          const vlanId = parseInt(vlanIdStr, 10);
          if (!Number.isNaN(vlanId)) {
            if (!portVlans.has(currentPort)) portVlans.set(currentPort, new Set());
            portVlans.get(currentPort).add(vlanId);
          }
        }
      }
    }

    if (portVlans.size === 0 && uciNetwork && uciNetwork.values) {
      for (const section of Object.values(uciNetwork.values)) {
        if (section['.type'] === 'bridge-vlan' && section.vlan && section.ports) {
          const vlanId = parseInt(section.vlan, 10);
          if (!Number.isNaN(vlanId)) {
            const ports = Array.isArray(section.ports) ? section.ports : [section.ports];
            for (const p of ports) {
              const portName = p.split(':')[0];
              if (!portVlans.has(portName)) portVlans.set(portName, new Set());
              portVlans.get(portName).add(vlanId);
            }
          }
        }
      }
    }

    for (const iface of interfaceDump.interface) {
      const name = iface.interface;
      const { device, l3_device: l3Device } = iface;

      const netInfo = {
        ipAddress: iface['ipv4-address']?.[0]?.address || null,
        mask: iface['ipv4-address']?.[0]?.mask || null,
        macAddress: iface.macaddr,
        gateway: iface.route?.[0]?.nexthop || null,
        dnsServers: iface['dns-server'] || [],
        device,
        l3Device,
        protocol: iface.proto,
        up: iface.up,
        ports: [],
      };

      const addPorts = (dev) => {
        if (!dev) return;
        if (bridgeToPorts.has(dev)) {
          netInfo.ports.push(...bridgeToPorts.get(dev));
        } else if (dev.includes('.')) {
          const [base, vlanIdStr] = dev.split('.');
          const vlanId = parseInt(vlanIdStr, 10);
          if (bridgeToPorts.has(base)) {
            const ports = bridgeToPorts.get(base);
            if (portVlans.size > 0 && !Number.isNaN(vlanId)) {
              const filtered = ports.filter((p) => portVlans.has(p) && portVlans.get(p).has(vlanId));
              netInfo.ports.push(...filtered);
            }
          }
        }
        if (dev.startsWith('eth') || dev.startsWith('lan') || dev.startsWith('wlan')) {
          netInfo.ports.push(dev);
        }
      };

      addPorts(device);
      addPorts(l3Device);

      if (wifi) {
        for (const radio of wifi) {
          for (const wif of radio.interfaces) {
            if (wif.network) {
              const nets = Array.isArray(wif.network) ? wif.network : [wif.network];
              if (nets.includes(name)) {
                netInfo.ports.push(wif.interface);
              }
            }
          }
        }
      }

      netInfo.ports = [...new Set(netInfo.ports)].sort();
      networks[name] = netInfo;
    }
    return networks;
  }

  _parseBridgePorts(brPortsOutput) {
    const portToBridge = new Map();
    if (brPortsOutput) {
      const lines = brPortsOutput.trim().split('\n');
      for (const line of lines) {
        const match = line.match(/\/sys\/class\/net\/([^/]+)\/brif\/([^/]+)\/port_no/);
        if (match) {
          portToBridge.set(match[2], match[1]);
        }
      }
    }
    return portToBridge;
  }

  static #processDeviceRecords(records, now) {
    const { mac } = records[0].device;
    this.#persistentMacCache[mac] = this.#persistentMacCache[mac] || {};
    const wifiSeenAt = ({ device }) => device.wifi.seenAt || device.lastSeen;
    const wifiRecords = records.filter((r) => r.device.wifi);
    if (wifiRecords.length > 0) this.#persistentMacCache[mac].wifiSeenAt = Math.max(...wifiRecords.map(wifiSeenAt));

    const directRecords = records.filter((r) => r.device.wifi || r.device.connectedVia === 'port');
    const lastActive = (record) => wifiSeenAt(record) - (record.device.wifi.inactiveTime || 0);
    const candidates = directRecords.length > 0 ? directRecords : [...records];
    candidates.sort((a, b) => {
      if (!!a.device.wifi !== !!b.device.wifi) {
        return a.device.wifi ? -1 : 1;
      }

      if (a.device.connectedVia === 'port' && b.device.connectedVia !== 'port') return -1;
      if (b.device.connectedVia === 'port' && a.device.connectedVia !== 'port') return 1;

      const aIsGw = this.#multiRouterCache[a.device.routerId]?.isInternetRouter || false;
      const bIsGw = this.#multiRouterCache[b.device.routerId]?.isInternetRouter || false;
      if (a.device.wifi && b.device.wifi) {
        if (lastActive(a) !== lastActive(b)) return lastActive(b) - lastActive(a);
      }
      if (aIsGw !== bIsGw) {
        return aIsGw ? 1 : -1;
      }

      return b.timestamp - a.timestamp;
    });
    let [bestRecord] = candidates;

    const current = this.#persistentMacCache[mac].connectedVia === 'wifi' && candidates
      .find((r) => r.device.wifi && r.device.routerId === this.#persistentMacCache[mac].routerId);
    if (current && bestRecord.device.wifi && current !== bestRecord) {
      const pollGap = Math.min(now - current.timestamp, 60000);
      if (lastActive(bestRecord) - lastActive(current) < ROAM_MARGIN + pollGap) bestRecord = current;
    }

    const result = { ...bestRecord.device };

    for (const record of records) {
      if (record === bestRecord) continue;
      this.#enrichRecord(result, record.device);
    }

    this.#enrichFromCache(result, this.#persistentMacCache[mac]);

    if (result.onlineSince) {
      result.onlineForSeconds = Math.floor((now - result.onlineSince) / 1000);
    }

    if (this.#persistentMacCache[mac]?.connectedVia === 'wifi' && result.connectedVia !== 'wifi') {
      const isGateway = this.#multiRouterCache[result.routerId]?.isInternetRouter || false;

      const isMoved = result.reachableAt > (this.#persistentMacCache[mac].wifiSeenAt || 0) + REACHABLE_MARGIN;

      if (isGateway && !isMoved) {
        const probationStart = this.#persistentMacCache[mac].probationStart || now;
        if (result.reachableAt !== null || now - probationStart < 120000) {
          this.#persistentMacCache[mac].probationStart = probationStart;
          return null;
        }
      }
    }
    if (this.#persistentMacCache[mac]) delete this.#persistentMacCache[mac].probationStart;

    const isStale = (now - result.lastSeen) > 30000;
    const isDegraded = result.connectedVia === 'unknown' || result.connectedVia === 'port' || result.connectedVia === 'shared-port';
    if (this.#persistentMacCache[mac]?.connectedVia === 'wifi' && isDegraded && isStale) {
      result.connectedVia = 'wifi';
      result.wifi = this.#persistentMacCache[mac].wifi;
    }

    this.#persistentMacCache[mac] = { ...this.#persistentMacCache[mac], ...result, lastSeen: result.lastSeen || now };

    return result;
  }

  static #enrichRecord(result, other) {
    if (other.name && other.name !== 'unknown' && other.name !== other.mac) {
      if (!result.name || result.name === 'unknown' || result.name === result.mac) {
        result.name = other.name;
      }
    }
    if (other.ip && other.ip !== 'unknown') {
      if (!result.ip || result.ip === 'unknown') {
        result.ip = other.ip;
      }
    }

    if (other.onlineSince && (!result.onlineSince || other.onlineSince < result.onlineSince)) {
      result.onlineSince = other.onlineSince;
    }
    if (other.lastSeen && (!result.lastSeen || other.lastSeen > result.lastSeen)) {
      result.lastSeen = other.lastSeen;
    }

    const resultHasTraffic = result.traffic && (result.traffic.rxBytes !== null || result.traffic.txBytes !== null);
    const otherHasTraffic = other.traffic && (other.traffic.rxBytes !== null || other.traffic.txBytes !== null);
    if (!resultHasTraffic && otherHasTraffic) {
      result.traffic = other.traffic;
      if (other.deviceTimestamp) result.deviceTimestamp = other.deviceTimestamp;
    }
    if (!result.wifi && other.wifi) {
      result.wifi = other.wifi;
      result.connectedVia = 'wifi';
    }
    if (!result.firewallZones && other.firewallZones) {
      result.firewallZones = other.firewallZones;
    }
    if (!result.firewallZone && other.firewallZone) {
      result.firewallZone = other.firewallZone;
    }
  }

  static #enrichFromCache(result, cached) {
    if (!cached) return;
    if ((!result.name || result.name === 'unknown' || result.name === result.mac) && cached.name) {
      result.name = cached.name;
    }
    if ((!result.ip || result.ip === 'unknown') && cached.ip) {
      result.ip = cached.ip;
    }

    if (cached.onlineSince && (!result.onlineSince || cached.onlineSince < result.onlineSince)) {
      result.onlineSince = cached.onlineSince;
    }

    const resultHasTraffic = result.traffic && (result.traffic.rxBytes !== null || result.traffic.txBytes !== null);
    if (!resultHasTraffic && cached.traffic) {
      result.traffic = cached.traffic;
      if (cached.deviceTimestamp) result.deviceTimestamp = cached.deviceTimestamp;
    }
    if (!result.firewallZones && cached.firewallZones) {
      result.firewallZones = cached.firewallZones;
    }
    if (!result.firewallZone && cached.firewallZone) {
      result.firewallZone = cached.firewallZone;
    }
  }

  _getBlockedMacs(firewallConfig) {
    if (!firewallConfig || !firewallConfig.values) return null;

    const blockedMacs = new Map(); // macClean -> { wan: false, lan: false }

    for (const section of Object.values(firewallConfig.values)) {
      if (section['.type'] === 'rule' && section.name) {
        const isEnabled = section.enabled === '1' || section.enabled === 1 || section.enabled === true || section.enabled === undefined;
        if (isEnabled) {
          const match = section.name.match(/^Homey_block_(wan|lan)_([0-9a-fA-F]{12})(?:_src_.*)?$/);
          if (match) {
            const type = match[1];
            const macClean = match[2];
            if (!blockedMacs.has(macClean)) blockedMacs.set(macClean, { wan: false, lan: false });
            blockedMacs.get(macClean)[type] = true;
          }
        }
      }
    }
    return blockedMacs;
  }
}

module.exports = OpenWRTRouter;
