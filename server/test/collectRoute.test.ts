import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';
import { HttpStatus } from '../src/http.js';
import { CollectHeader } from '../src/routes/collect.js';
import { REJECTION_BODY } from '../src/routes/rejection.js';
import { FakeDevice } from './support/appAttest.js';
import {
  IDEMPOTENCY_TTL_MS,
  NONCE_TTL_MS,
  attest,
  collect,
  createTestApp,
  examplePayload,
  requestNonce,
  signedRequest,
} from './support/testApp.js';

async function setup() {
  const context = await createTestApp();
  const device = FakeDevice.create(context.authority);
  await attest(context.app, device);
  return { ...context, device };
}

describe('POST /v1/collect', () => {
  it('records a signed payload from an attested device', async () => {
    const { app, device, eventStore, attestKeyStore, clock } = await setup();
    const payload = examplePayload(await requestNonce(app));
    const response = await collect(app, signedRequest(device, payload, randomUUID()));
    assert.equal(response.statusCode, HttpStatus.created);
    const { eventId } = response.json<{ eventId: string }>();
    assert.deepEqual(eventStore.all(), [{ eventId, keyId: device.keyIdBase64, receivedAt: clock.now(), payload }]);
    assert.equal(attestKeyStore.find(device.keyIdBase64)?.counter, 1);
  });

  it('accepts consecutive requests with increasing counters', async () => {
    const { app, device, eventStore } = await setup();
    for (let request = 0; request < 3; request++) {
      const payload = examplePayload(await requestNonce(app));
      const response = await collect(app, signedRequest(device, payload, randomUUID()));
      assert.equal(response.statusCode, HttpStatus.created);
    }
    assert.equal(eventStore.all().length, 3);
  });

  it('rejects a byte-for-byte replay', async () => {
    const { app, device, eventStore } = await setup();
    const request = signedRequest(device, examplePayload(await requestNonce(app)), randomUUID());
    await collect(app, request);
    const replay = await collect(app, request);
    assert.equal(replay.statusCode, HttpStatus.unauthorized);
    assert.deepEqual(replay.json(), REJECTION_BODY);
    assert.equal(eventStore.all().length, 1);
  });

  it('rejects an older assertion that arrives after a newer one', async () => {
    const { app, device } = await setup();
    const older = signedRequest(device, examplePayload(await requestNonce(app)), randomUUID());
    const newer = signedRequest(device, examplePayload(await requestNonce(app)), randomUUID());
    assert.equal((await collect(app, newer)).statusCode, HttpStatus.created);
    assert.equal((await collect(app, older)).statusCode, HttpStatus.unauthorized);
  });

  it('rejects a body altered after signing', async () => {
    const { app, device, eventStore } = await setup();
    const payload = examplePayload(await requestNonce(app));
    const request = signedRequest(device, payload, randomUUID());
    const tampered = { ...request, body: Buffer.from(JSON.stringify({ ...payload, action: 'payment' })) };
    const response = await collect(app, tampered);
    assert.equal(response.statusCode, HttpStatus.unauthorized);
    assert.equal(eventStore.all().length, 0);
  });

  it('rejects a body that was only re-serialized', async () => {
    const { app, device } = await setup();
    const payload = examplePayload(await requestNonce(app));
    const request = signedRequest(device, payload, randomUUID());
    const reformatted = { ...request, body: Buffer.from(JSON.stringify(payload, null, 2)) };
    assert.equal((await collect(app, reformatted)).statusCode, HttpStatus.unauthorized);
  });

  it('rejects a key that was never attested', async () => {
    const { app, authority } = await setup();
    const stranger = FakeDevice.create(authority);
    const request = signedRequest(stranger, examplePayload(await requestNonce(app)), randomUUID());
    const response = await collect(app, request);
    assert.equal(response.statusCode, HttpStatus.unauthorized);
    assert.deepEqual(response.json(), REJECTION_BODY);
  });

  it('rejects an assertion from one attested device presented under another key', async () => {
    const { app, device, authority } = await setup();
    const other = FakeDevice.create(authority);
    await attest(app, other);
    const request = signedRequest(other, examplePayload(await requestNonce(app)), randomUUID());
    request.headers[CollectHeader.keyId] = device.keyIdBase64;
    assert.equal((await collect(app, request)).statusCode, HttpStatus.unauthorized);
  });

  it('rejects a nonce the server never issued', async () => {
    const { app, device, eventStore } = await setup();
    const invented = Buffer.alloc(32, 1).toString('base64url');
    const response = await collect(app, signedRequest(device, examplePayload(invented), randomUUID()));
    assert.equal(response.statusCode, HttpStatus.unauthorized);
    assert.equal(eventStore.all().length, 0);
  });

  it('rejects a nonce that expired before the request arrived', async () => {
    const { app, device, clock } = await setup();
    const request = signedRequest(device, examplePayload(await requestNonce(app)), randomUUID());
    clock.advance(NONCE_TTL_MS);
    assert.equal((await collect(app, request)).statusCode, HttpStatus.unauthorized);
  });

  it('rejects a nonce already spent by another request', async () => {
    const { app, device } = await setup();
    const nonce = await requestNonce(app);
    await collect(app, signedRequest(device, examplePayload(nonce), randomUUID()));
    const response = await collect(app, signedRequest(device, examplePayload(nonce), randomUUID()));
    assert.equal(response.statusCode, HttpStatus.unauthorized);
  });

  it('returns the first result when a retry reuses the idempotency key', async () => {
    const { app, device, eventStore } = await setup();
    const idempotencyKey = randomUUID();
    const first = await collect(app, signedRequest(device, examplePayload(await requestNonce(app)), idempotencyKey));
    const retry = await collect(app, signedRequest(device, examplePayload(await requestNonce(app)), idempotencyKey));
    assert.equal(retry.statusCode, HttpStatus.created);
    assert.deepEqual(retry.json(), first.json());
    assert.equal(eventStore.all().length, 1);
  });

  it('treats the idempotency key without regard to letter case', async () => {
    const { app, device, eventStore } = await setup();
    const idempotencyKey = randomUUID();
    await collect(app, signedRequest(device, examplePayload(await requestNonce(app)), idempotencyKey));
    const retry = signedRequest(device, examplePayload(await requestNonce(app)), idempotencyKey.toUpperCase());
    assert.equal((await collect(app, retry)).statusCode, HttpStatus.created);
    assert.equal(eventStore.all().length, 1);
  });

  it('records again once the idempotency window has closed', async () => {
    const { app, device, eventStore, clock } = await setup();
    const idempotencyKey = randomUUID();
    await collect(app, signedRequest(device, examplePayload(await requestNonce(app)), idempotencyKey));
    clock.advance(IDEMPOTENCY_TTL_MS);
    await collect(app, signedRequest(device, examplePayload(await requestNonce(app)), idempotencyKey));
    assert.equal(eventStore.all().length, 2);
  });

  it('keeps idempotency keys separate per device', async () => {
    const { app, device, authority, eventStore } = await setup();
    const other = FakeDevice.create(authority);
    await attest(app, other);
    const idempotencyKey = randomUUID();
    await collect(app, signedRequest(device, examplePayload(await requestNonce(app)), idempotencyKey));
    await collect(app, signedRequest(other, examplePayload(await requestNonce(app)), idempotencyKey));
    assert.equal(eventStore.all().length, 2);
  });

  it('answers 400 for a signed payload that breaks the schema and still advances the counter', async () => {
    const { app, device, attestKeyStore, eventStore } = await setup();
    const payload = { ...examplePayload(await requestNonce(app)), schemaVersion: 99 };
    const response = await collect(app, signedRequest(device, payload, randomUUID()));
    assert.equal(response.statusCode, HttpStatus.badRequest);
    assert.equal(response.json<{ error: string }>().error, 'invalid_payload');
    assert.equal(attestKeyStore.find(device.keyIdBase64)?.counter, 1);
    assert.equal(eventStore.all().length, 0);
  });

  it('answers 400 for a signed body that is not JSON', async () => {
    const { app, device } = await setup();
    const body = Buffer.from('not json');
    const request = signedRequest(device, {}, randomUUID());
    const headers = { ...request.headers, [CollectHeader.assertion]: device.assert(body).toString('base64') };
    assert.equal((await collect(app, { body, headers })).statusCode, HttpStatus.badRequest);
  });

  for (const missing of Object.values(CollectHeader)) {
    it(`answers 400 without the ${missing} header`, async () => {
      const { app, device } = await setup();
      const request = signedRequest(device, examplePayload(await requestNonce(app)), randomUUID());
      delete request.headers[missing];
      assert.equal((await collect(app, request)).statusCode, HttpStatus.badRequest);
    });
  }

  it('answers 400 for an idempotency key that is not a UUID', async () => {
    const { app, device } = await setup();
    const request = signedRequest(device, examplePayload(await requestNonce(app)), 'not-a-uuid');
    assert.equal((await collect(app, request)).statusCode, HttpStatus.badRequest);
  });

  it('leaves the JSON parser of other routes untouched', async () => {
    const { app } = await setup();
    const response = await app.inject({ method: 'POST', url: '/v1/attest/ios', payload: { keyId: 'abc' } });
    assert.equal(response.statusCode, HttpStatus.badRequest);
    assert.match(response.json<{ message: string }>().message, /attestation/);
  });
});
