'use strict';

const wait = (device, ms) => new Promise((resolve) => {
  device.homey.setTimeout(resolve, ms);
});

/**
 * Makes the capabilities of a device match a list, rebuilding only from the first difference in order.
 * @param {object} device - Homey device.
 * @param {string[]} correctCaps - Wanted capabilities, in tile order.
 */
module.exports = async function migrateCapabilities(device, correctCaps) {
  const remove = async (cap) => {
    device.log(`removing capability ${cap} for ${device.getName()}`);
    await device.removeCapability(cap);
    await wait(device, 1000);
  };

  for (const cap of device.getCapabilities().filter((c) => !correctCaps.includes(c))) await remove(cap);

  const active = device.getCapabilities();
  let index = 0;
  while (index < active.length && active[index] === correctCaps[index]) index += 1;

  const values = new Map(active.slice(index).map((cap) => [cap, device.getCapabilityValue(cap)]));
  for (const cap of active.slice(index).reverse()) await remove(cap);
  for (const cap of correctCaps.slice(index)) {
    device.log(`adding capability ${cap} for ${device.getName()}`);
    await device.addCapability(cap);
    const value = values.get(cap);
    if (value !== undefined && value !== null) await device.setCapabilityValue(cap, value).catch(device.error);
    await wait(device, 1000);
  }
};
