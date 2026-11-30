# Threat model

## What is being protected

A customer's onboarding and login flows, against requests that do not come from a real person using the genuine app on a real phone.

## Trust boundaries

| Component | Trusted? | Consequence |
|---|---|---|
| The phone and everything running on it | No | Values it reports are claims. No decision is made there. |
| The SDK binary | No | It can be extracted and hooked, so it holds no secrets. |
| Apple and Google attestation services | Yes | Their signatures are the only client-side evidence treated as proof. |
| This server | Yes | Verification, history and scoring live here. |
| The customer backend | Yes | It holds the secret key and makes the final decision. |

## Attacks and what answers them

| Attack | Primary answer | Supporting signals |
|---|---|---|
| Script calling the API with invented identifiers | Assertion required on sensitive requests | TLS fingerprint, datacenter IP |
| Replaying a captured request | Single-use nonce, assertion counter | Client timestamp skew |
| Altering a payload in transit or before sending | Assertion signed over the exact body bytes | Certificate pinning |
| Repackaged app (re-signed with another team or key) | App identity check, `appIntegrity` verdict | |
| Emulator or virtual device | Attestation fails or reports software-only keys | Hardware mismatches, sensor data |
| Hooking the genuine app on a jailbroken or rooted device | Not solved by attestation. Server never trusts security-critical values from the client. | Integrity checks reported as signals, disagreement between redundant checks |
| Forged hardware verdict from a leaked key | Revocation list, the same certificate seen on many devices | Behavior, network |
| Device farm of real phones | Not solved by attestation. Attestation risk metric, per-device caps, velocity. | Motion data, network clustering |
| One device submitting many identities | Server-side history per install | |

## Design rules that follow

1. Report, never enforce on the device. Integrity checks produce signals. Blocking locally would show an attacker where the check is.
2. "Missing" and "failed" are different values. A check that could not run reports `null`, not `false`.
3. Fail open with reduced trust when Apple or Google is unreachable. An outage must not lock users out, and it must not grant a clean result either.
4. Every signed request is bound to its body, a server nonce and a timestamp.

## Out of scope for this proof of concept

- Residential proxy detection and IP reputation feeds
- A trained model. Scoring is rule based with reason codes.
- Cross-customer identity linking
- Runtime protection of the SDK beyond basic string and symbol hygiene
