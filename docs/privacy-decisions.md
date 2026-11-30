# Privacy decisions

Each decision below is a constraint on the code, not an aspiration. The SDK runs inside other companies' apps, so a violation here becomes their App Review rejection.

## 1. No identifier derived from device attributes

Model, OS version, locale and time zone are sent as separate fields and used only as inputs to a risk score for the current request. They are never hashed together, stored as a key, or looked up to recognize a device. Apple prohibits that regardless of tracking consent, and it is fingerprinting even when used inside a single app.

## 2. Identifiers stay inside one customer's app

| Identifier      | Scope         | Resets when                                                       | PS
|-----------------|---------------|-------------------------------------------------------------------|
| `installId`.    | One app       | iOS: device erase. Android: uninstall.                            | (iOS: Keychain, this device only. Android: app storage, excluded from backup)
| `vendorScopedId`| One developer | iOS: all of the developer's apps removed. Android: factory reset. | (iOS: IDFV. Android: ANDROID_ID)

Both are scoped by the platform to the host app's developer account, so they cannot link a device across customers. The design does not try to work around that.

## 3. No advertising identifiers

IDFA and the Android advertising ID are not read. The SDK never triggers the App Tracking Transparency prompt.

## 4. No Required Reason API is used to identify a device

The SDK does not read system boot time, disk space or the list of active keyboards. Its privacy manifest declares only what it actually calls.

## 5. Behavior is summarized on the device

For tracked form fields the SDK sends derived values: whether text was pasted, typing duration, number of corrections, number of times the app left the foreground. It never sends keystrokes, field contents or raw sensor streams. The host app chooses which fields are tracked. Nothing is observed by swizzling.

## 6. Installed apps are never listed

On Android, risky-app detection comes from the Play Integrity verdict. The SDK requests no package visibility beyond what the platform grants by default.

## 7. Trust comes from the platform's own attestation

App Attest and Play Integrity are the mechanisms Apple and Google built for this purpose. Device memory across reinstalls, where needed, uses DeviceCheck bits rather than any persistent identifier.

## 8. Identity data is keyed, not hashed

When the server stores values with few possible inputs, such as a phone number, it stores HMAC-SHA256 under a key held outside the database. A plain hash of such a value can be reversed by trying every input.

## What a host app must declare

| Data | Purpose | Linked to user |
|---|---|---|
| Device ID (`installId`, `vendorScopedId`) | App functionality: fraud prevention | Yes, once the customer associates it with an account |
| Product interaction (form behavior summaries) | App functionality: fraud prevention | Yes |
| Other diagnostic data (integrity check results, device model, OS version) | App functionality: fraud prevention | Yes |

No data is used for tracking as Apple defines it.
