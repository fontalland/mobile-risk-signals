import { buildApp } from './app.js';
import { appIdentity } from './appattest/appIdentity.js';
import { loadTrustedRoot } from './appattest/appleRoot.js';
import { InMemoryAttestKeyStore } from './appattest/attestKeyStore.js';
import { createAttestationVerifier } from './appattest/attestation.js';
import { systemClock } from './clock.js';
import { loadConfig } from './config.js';
import { withEnvFile } from './envFile.js';
import { InMemoryEventStore } from './events/eventStore.js';
import { InMemoryIdempotencyStore } from './idempotency/idempotencyStore.js';
import { InMemoryNonceStore } from './nonce/nonceStore.js';
import { createPayloadValidator } from './payload/payloadValidator.js';

const LISTEN_HOST = '0.0.0.0';
const SHUTDOWN_SIGNALS = ['SIGINT', 'SIGTERM'] as const;

const config = loadConfig(withEnvFile(process.env));
const clock = systemClock;
const identity = appIdentity(config.appleTeamId, config.iosBundleId, config.appAttestEnvironment);

const app = buildApp({
  nonceStore: new InMemoryNonceStore(clock, config.nonceTtlMs, config.nonceCapacity),
  nonceTtlMs: config.nonceTtlMs,
  attestationVerifier: createAttestationVerifier({
    trustedRoot: loadTrustedRoot(config.appleRootCaPath),
    identity,
    clock,
  }),
  attestKeyStore: new InMemoryAttestKeyStore(),
  identity,
  payloadValidator: createPayloadValidator(),
  idempotencyStore: new InMemoryIdempotencyStore(clock, config.idempotencyTtlMs),
  eventStore: new InMemoryEventStore(),
  clock,
  logger: true,
});

for (const signal of SHUTDOWN_SIGNALS) {
  process.once(signal, () => void app.close());
}

await app.listen({ port: config.port, host: LISTEN_HOST });
