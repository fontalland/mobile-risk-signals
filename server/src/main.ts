import { buildApp } from './app.js';
import { systemClock } from './clock.js';
import { loadConfig } from './config.js';
import { InMemoryNonceStore } from './nonce/nonceStore.js';

const LISTEN_HOST = '0.0.0.0';
const SHUTDOWN_SIGNALS = ['SIGINT', 'SIGTERM'] as const;

const config = loadConfig();
const app = buildApp({
  nonceStore: new InMemoryNonceStore(systemClock, config.nonceTtlMs, config.nonceCapacity),
  nonceTtlMs: config.nonceTtlMs,
});

for (const signal of SHUTDOWN_SIGNALS) {
  process.once(signal, () => void app.close());
}

await app.listen({ port: config.port, host: LISTEN_HOST });
