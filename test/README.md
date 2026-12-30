# Tests

`npm test` runs all cases, without Homey, router or network (only localhost). `/test/` is not part of the app package.

| File | Covers |
| --- | --- |
| `cases/router.test.js` | Reading a router (fake shell output), polling load, WAN, blocking, switched-off radios |
| `cases/presence.test.js` | Leaving, returning, WiFi to cable, ping check, "offline after" |
| `cases/ssh.test.js` | Login with password and key, installing and removing the key of the app, repair, changed router identity (local SSH server) |
| `cases/startup.test.js` | Stored devices after an app start |
| `cases/drivers.test.js` | New device and roaming flows, package consent, tile migration, speeds, block buttons, devices with two MACs, translations, password not logged |

The clock is fake: use `advance(seconds)`. Device state is shared within a file, so use a new MAC per test.
`/test.js` in the root is a manual check against a real router.
