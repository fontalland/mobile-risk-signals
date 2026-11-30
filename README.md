# Mobile Risk Signals

A proof of concept of a fraud-signal SDK for iOS and Android, together with the server that verifies what the SDKs send.

It answers two questions about a request without fingerprinting the device:

- **Recognition:** has this install been seen before?
- **Trust:** is this a genuine copy of the app running on genuine hardware?

Identifiers answer the first question and are treated as claims. Platform attestation (App Attest, Play Integrity) answers the second and is verified on the server. Everything else is a feature in a risk score, never an identifier.

## Status

| Part | State |
|---|---|
| Threat model, privacy decisions, payload schema v1 | Written |
| Server: single-use nonce endpoint | Built and tested |
| Server: App Attest attestation and assertion verification | Not started |
| iOS SDK (Swift package) | Not started |
| Android SDK (Kotlin library) | Not started |
| Session token, scoring and decision endpoint | Not started |

**Not yet run on a physical device.** App Attest needs an active Apple Developer Program membership and a real iPhone. Until that run happens, attestation verification is tested against synthetic attestations signed by a test root, and this README will say so.

## Layout

| Folder | Contents |
|---|---|
| `docs/` | Threat model, privacy decisions, payload format |
| `schema/` | Payload JSON Schema shared by both SDKs and the server, with examples |
| `server/` | Node 22 and TypeScript verification server |
| `ios/` | Swift package and sample app |
| `android/` | Kotlin library and sample app |

## Request flow

```
Host app ── collect() ──▶ SDK ── signed payload ──▶ this server
   ▲                                                    │
   └────────────── session token ◀──────────────────────┘
Host app ── request + session token ──▶ customer backend
Customer backend ── token + secret key ──▶ this server ──▶ score and reason codes
```

The score never passes through the phone. The SDK holds a publishable key only.

## Run the server

```
cd server
npm install
npm test
npm run build && npm start
```

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | 8080 | Listening port |
| `NONCE_TTL_SECONDS` | 120 | Lifetime of an issued nonce |
| `NONCE_CAPACITY` | 10000 | Maximum outstanding nonces |
