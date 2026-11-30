import { readFileSync } from 'node:fs';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../../src/app.js';
import { InMemoryAttestKeyStore } from '../../src/appattest/attestKeyStore.js';
import { createAttestationVerifier } from '../../src/appattest/attestation.js';
import { InMemoryEventStore } from '../../src/events/eventStore.js';
import { InMemoryIdempotencyStore } from '../../src/idempotency/idempotencyStore.js';
import { InMemoryNonceStore } from '../../src/nonce/nonceStore.js';
import { createPayloadValidator } from '../../src/payload/payloadValidator.js';
import { CollectHeader, type CollectResult } from '../../src/routes/collect.js';
import { type FakeDevice, TEST_IDENTITY, createTestAuthority } from './appAttest.js';
import { FakeClock } from './fakeClock.js';

export const START = Date.UTC(2026, 10, 27);
export const NONCE_TTL_MS = 90_000;
export const IDEMPOTENCY_TTL_MS = 3_600_000;
const DEFAULT_NONCE_CAPACITY = 100;

export async function createTestApp(nonceCapacity = DEFAULT_NONCE_CAPACITY) {
  const clock = new FakeClock(START);
  const authority = await createTestAuthority(START);
  const nonceStore = new InMemoryNonceStore(clock, NONCE_TTL_MS, nonceCapacity);
  const attestKeyStore = new InMemoryAttestKeyStore();
  const eventStore = new InMemoryEventStore();
  const app = buildApp({
    nonceStore,
    nonceTtlMs: NONCE_TTL_MS,
    attestationVerifier: createAttestationVerifier({ trustedRoot: authority.root, identity: TEST_IDENTITY, clock }),
    attestKeyStore,
    identity: TEST_IDENTITY,
    payloadValidator: createPayloadValidator(),
    idempotencyStore: new InMemoryIdempotencyStore<CollectResult>(clock, IDEMPOTENCY_TTL_MS),
    eventStore,
    clock,
    logger: false,
  });
  return { app, clock, authority, nonceStore, attestKeyStore, eventStore };
}

export async function requestNonce(app: FastifyInstance): Promise<string> {
  const response = await app.inject({ method: 'POST', url: '/v1/nonce' });
  return response.json<{ nonce: string }>().nonce;
}

export async function attest(app: FastifyInstance, device: FakeDevice, nonce?: string) {
  const challenge = nonce ?? (await requestNonce(app));
  const attestation = await device.attest(Buffer.from(challenge));
  return app.inject({
    method: 'POST',
    url: '/v1/attest/ios',
    payload: { keyId: device.keyIdBase64, attestation: attestation.toString('base64'), nonce: challenge },
  });
}

export function examplePayload(nonce: string): Record<string, any> {
  const url = new URL('../../../schema/examples/ios-signup.v1.json', import.meta.url);
  return { ...JSON.parse(readFileSync(url, 'utf8')), nonce };
}

export interface SignedRequest {
  body: Buffer;
  headers: Record<string, string>;
}

export function signedRequest(device: FakeDevice, payload: unknown, idempotencyKey: string): SignedRequest {
  const body = Buffer.from(JSON.stringify(payload));
  return {
    body,
    headers: {
      'content-type': 'application/json',
      [CollectHeader.keyId]: device.keyIdBase64,
      [CollectHeader.assertion]: device.assert(body).toString('base64'),
      [CollectHeader.idempotencyKey]: idempotencyKey,
    },
  };
}

export function collect(app: FastifyInstance, request: SignedRequest) {
  return app.inject({ method: 'POST', url: '/v1/collect', payload: request.body, headers: request.headers });
}
