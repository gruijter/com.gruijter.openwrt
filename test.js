'use strict';

const OpenWRTRouter = require('./lib/openwrt');

try {
  const env = require('./zzz_creds.json');
  Object.assign(process.env, env);
} catch (err) {
}

// Configuration - Replace with your router details or set via ENV variables
const baseConfig = {
  username: process.env.ROUTER_USER || 'root',
  password: process.env.ROUTER_PASSWORD || '', // Leave empty if using key agent or no password
  timeout: 10000,
  debug: true,
  pingCheck: true,
};

async function runTest() {
  console.log('--- 0. Network Discovery ---');
  let discovered = [];
  try {
    discovered = await OpenWRTRouter.discover({ timeout: 2000, silent: false });
    console.log(`Discovered ${discovered.length} OpenWRT routers:`);
    discovered.forEach((r) => console.log(` - ${r.ip} (${r.hostname || 'N/A'})`));
  } catch (e) {
    console.error('Discovery failed:', e.message);
    return;
  }

  if (discovered.length === 0) {
    console.log('No routers found. Exiting.');
    return;
  }

  const routerInstances = [];

  console.log('\n--- 1. Connecting and Fetching Static Data ---');

  for (const discRouter of discovered) {
    console.log(`\nProcessing ${discRouter.ip} (${discRouter.hostname})...`);
    const config = { ...baseConfig, host: discRouter.ip };
    const router = new OpenWRTRouter(config);
    routerInstances.push(router);

    try {
      await router.login();
      console.log(`[${discRouter.ip}] Login successful.`);

      console.time(`[${discRouter.ip}] getStaticRouterInfo`);
      const staticInfo = await router.getStaticRouterInfo();
      console.timeEnd(`[${discRouter.ip}] getStaticRouterInfo`);
      console.log(`[${discRouter.ip}] Model: ${staticInfo.model}, FW: ${staticInfo.firmwareVersion}, LuCI: ${staticInfo.luciVersion}`);
      console.log(`[${discRouter.ip}] Roles: DHCP=${staticInfo.isDhcpServer}, Firewall=${staticInfo.isFirewall}, Router=${staticInfo.isInternetRouter}, AP=${staticInfo.isAp}`);

      if (baseConfig.debug && staticInfo.cpuMaxFreq) console.log(`[${discRouter.ip}] Max Frequencies: ${staticInfo.cpuMaxFreq.join('/')} MHz`);

      console.log(`[${discRouter.ip}] Packages: nlbwmon=${router.isNlbwmonInstalled}, etherwake=${router.isEtherWakeInstalled}`);

      if (staticInfo.wifi && staticInfo.wifi.length > 0) {
        staticInfo.wifi.forEach((radio) => {
          console.log(`[${discRouter.ip}] Radio ${radio.radio}: Ch ${radio.channel}, Ifaces: ${radio.interfaces.length}`);
        });
      }

      router.updateOptions({ timeout: 12000 });

      routerInstances.pop();
      routerInstances.push({ router, staticInfo, ip: discRouter.ip });

    } catch (e) {
      console.error(`[${discRouter.ip}] Failed: ${e.message}`);
    }
  }

  if (routerInstances.length === 0) {
    console.log('No routers connected. Exiting.');
    return;
  }

  console.log('\n--- 2. Starting Polling Loop (5 iterations, 15s interval) ---');

  for (let i = 1; i <= 5; i++) {
    console.log(`\n=== Poll #${i} ===`);
    const routerData = [];

    for (const instance of routerInstances) {
      const { router, staticInfo, ip } = instance;
      try {
        console.time(`[${ip}] getRouterStatus`);
        const status = await router.getRouterStatus();
        console.timeEnd(`[${ip}] getRouterStatus`);

        const cpuFreq = status.routerInfo.cpuFreq && status.routerInfo.cpuFreq.length ? ` (${status.routerInfo.cpuFreq.join('/')} MHz)` : '';
        const cpuScaling = status.routerInfo.cpuScaling !== null ? ` [${status.routerInfo.cpuScaling}%]` : '';
        const cpuUsage = status.routerInfo.cpuUsage !== null ? `${status.routerInfo.cpuUsage}%` : 'calc...';
        const currentErrors = (status.routerInfo.wan?.stats?.rxErrors || 0)
          + (status.routerInfo.wan?.stats?.rxDrops || 0)
          + (status.routerInfo.wan?.stats?.txErrors || 0)
          + (status.routerInfo.wan?.stats?.txDrops || 0);

        let errorRate = 0;
        const routerTime = status.routerInfo.timestamp || (status.routerInfo.localtime ? status.routerInfo.localtime.getTime() : Date.now());
        if (instance.lastStats && (routerTime - instance.lastStats.time > 0)) {
          errorRate = Math.round((currentErrors - instance.lastStats.errors) * (60000 / (routerTime - instance.lastStats.time)));
        }
        instance.lastStats = { time: routerTime, errors: currentErrors };

        // eslint-disable-next-line max-len
        console.log(`[${ip}] Clients: ${status.routerInfo.totalClientCount}, CPU: ${cpuUsage}${cpuFreq}${cpuScaling}, Mem: ${status.routerInfo.memory.usage}%, PktErr: ${errorRate}/min, Ts: ${routerTime}`);

        if (i === 1 && status.attachedDevices.length > 0 && staticInfo.isFirewall) {
          const testDev = status.attachedDevices[0];
          const isBlocked = await router.isDeviceBlocked(testDev.mac);
          console.log(`[${ip}] Firewall check (${testDev.name} | ${testDev.mac}): ${isBlocked}`);
        }

        if (baseConfig.debug && i === 1) {
          console.log(`[${ip}] Raw Status Object Keys:`, Object.keys(status));
        }

        routerData.push({
          routerInfo: {
            routerId: staticInfo.uniqueId,
            routerName: staticInfo.hostname,
            isInternetRouter: staticInfo.isInternetRouter,
          },
          attachedDevices: status.attachedDevices,
        });
      } catch (e) {
        console.error(`[${ip}] Poll failed: ${e.message}`);
      }
    }

    const registeredRouterIds = routerData.map((d) => d.routerInfo.routerId);
    let aggregatedDevices = [];
    for (const data of routerData) {
      aggregatedDevices = OpenWRTRouter.aggregateDevices(data.routerInfo, data.attachedDevices, registeredRouterIds);
    }

    console.log(`Total Aggregated Devices: ${aggregatedDevices.length}`);

    if (i === 5) {
      aggregatedDevices.sort((a, b) => {
        const ipA = a.ip === 'unknown' ? '0.0.0.0' : a.ip;
        const ipB = b.ip === 'unknown' ? '0.0.0.0' : b.ip;
        return ipA.localeCompare(ipB, undefined, { numeric: true });
      });

      aggregatedDevices.forEach((d) => {
        let extra = '';
        if (d.wifi) {
          extra += ` [WiFi: ${d.wifi.ssid} ${d.wifi.signal}dBm`;
          if (d.wifi.frequency) extra += `, ${d.wifi.frequency}MHz`;
          if (d.wifi.rxChannelWidth) extra += `, ${d.wifi.rxChannelWidth}MHz`;
          if (d.wifi.rxMcs !== null) extra += `, MCS${d.wifi.rxMcs}`;
          if (d.wifi.inactiveTime) extra += `, Inactive: ${Math.round(d.wifi.inactiveTime / 60000)}m`;
          extra += ']';
        }
        if (d.connectedVia === 'uplink') extra += ' [UPLINK]';

        console.log(`- [${d.mac}] ${d.name} (${d.ip})`);
        console.log(`    Via: ${d.connectedVia} on ${d.routerName} (${d.interface || 'N/A'})${extra}`);
      });
    }

    if (i < 5) {
      await new Promise((resolve) => setTimeout(resolve, 15000));
    }
  }

  console.log('\n--- 3. Testing Block/Unblock ---');
  const testMac = process.env.TEST_DEVICE;

  if (!testMac) {
    console.log('Skipping Block/Unblock test: TEST_DEVICE not set in zzz_creds.json');
  } else {
    const firewallRouterInstance = routerInstances.find((inst) => inst.staticInfo.isFirewall);

    if (firewallRouterInstance) {
      const { router, ip } = firewallRouterInstance;
      console.log(`[${ip}] Found firewall-capable router. Testing block/unblock for MAC: ${testMac}`);

      try {
        console.log(`[${ip}] Pre-test cleanup: Ensuring no blocks are active for ${testMac}...`);
        await router.setDevice(testMac, 'allow', 'all');
        console.log(`[${ip}] --> Cleanup complete.`);

        console.log(`[${ip}] Attempting to BLOCK WAN for ${testMac}...`);
        await router.setDevice(testMac, 'block', 'wan');
        console.log(`[${ip}] --> SUCCESS: Block command sent for ${testMac}.`);

        let blockStatus = await router.isDeviceBlocked(testMac);
        console.log(`[${ip}] --> VERIFY: Block status is '${blockStatus}'`);

        console.log(`[${ip}] Waiting 5 seconds...`);
        await new Promise((resolve) => setTimeout(resolve, 5000));

        console.log(`[${ip}] Attempting to ALLOW WAN for ${testMac}...`);
        await router.setDevice(testMac, 'allow', 'wan');
        console.log(`[${ip}] --> SUCCESS: Allow command sent for ${testMac}.`);

        blockStatus = await router.isDeviceBlocked(testMac);
        console.log(`[${ip}] --> VERIFY: Block status is '${blockStatus}'`);

        console.log(`[${ip}] Attempting to BLOCK LAN for ${testMac}...`);
        await router.setDevice(testMac, 'block', 'lan');
        console.log(`[${ip}] --> SUCCESS: Block command sent for ${testMac}.`);

        blockStatus = await router.isDeviceBlocked(testMac);
        console.log(`[${ip}] --> VERIFY: Block status is '${blockStatus}'`);

        console.log(`[${ip}] Waiting 5 seconds...`);
        await new Promise((resolve) => setTimeout(resolve, 5000));

        console.log(`[${ip}] Attempting to ALLOW LAN for ${testMac}...`);
        await router.setDevice(testMac, 'allow', 'lan');
        console.log(`[${ip}] --> SUCCESS: Allow command sent for ${testMac}.`);

        blockStatus = await router.isDeviceBlocked(testMac);
        console.log(`[${ip}] --> VERIFY: Block status is '${blockStatus}'`);
      } catch (e) {
        console.error(`[${ip}] --> FAILED to block/unblock ${testMac}: ${e.message}`);
        console.error(e);
      }
    } else {
      console.log('Could not find a firewall-capable router to test blocking.');
    }
  }

  console.log('\n--- 4. Cleanup ---');
  for (const { router } of routerInstances) {
    try {
      await router.logout();
    } catch (e) { }
  }
  console.log('\nLogging out...');
  console.log('Done.');
  process.exit(0);
}

runTest();
