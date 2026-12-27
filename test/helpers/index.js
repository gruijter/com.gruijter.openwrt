/* eslint-disable max-classes-per-file */

'use strict';

const Module = require('module');

const load = Module._load;
Module._load = function loadWithoutHomey(name, ...args) {
  if (name === 'homey') return { App: class {}, Driver: class {}, Device: class {} };
  return load.call(this, name, ...args);
};

let now = Date.now();
Date.now = () => now;

const Router = require('../../lib/openwrt');

const SEP = '___SEP___';

/** A router that answers from `sections` ({ BOARD: '...' }) instead of over SSH; `commands` holds what was sent. */
class FakeRouter extends Router {
  constructor(sections, options = {}) {
    super(options);
    this.sections = sections;
    this.commands = [];
  }

  async _execSsh(command) {
    this.commands.push(command);
    if (command.startsWith('ubus call uci get')) return this.sections.UCI_FW;
    const names = [...command.matchAll(/echo "___SEP___([^"]+)"/g)].map((match) => match[1]);
    return names.filter((name) => name !== this.cutAt).map((name) => `${SEP}${name}\n${this.sections[name] || ''}\n`).join('');
  }
}

module.exports = {
  Router,
  FakeRouter,
  /** Moves the clock of the app, in seconds. */
  advance: (seconds) => {
    now += seconds * 1000;
  },
};
