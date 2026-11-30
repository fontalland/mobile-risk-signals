import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { HttpStatus } from '../src/http.js';
import { REJECTION_BODY } from '../src/routes/rejection.js';
import { FakeDevice, createTestAuthority } from './support/appAttest.js';
import { NONCE_TTL_MS, START, attest, createTestApp, requestNonce } from './support/testApp.js';

describe('POST /v1/attest/ios', () => {
  it('registers a genuine key with a zero counter', async () => {
    const { app, authority, attestKeyStore } = await createTestApp();
    const device = FakeDevice.create(authority);
    const response = await attest(app, device);
    assert.equal(response.statusCode, HttpStatus.created);
    assert.deepEqual(response.json(), { keyId: device.keyIdBase64 });
    assert.equal(attestKeyStore.find(device.keyIdBase64)?.counter, 0);
  });

  it('rejects a nonce the server never issued', async () => {
    const { app, authority, attestKeyStore } = await createTestApp();
    const device = FakeDevice.create(authority);
    const response = await attest(app, device, 'invented-by-the-client');
    assert.equal(response.statusCode, HttpStatus.unauthorized);
    assert.deepEqual(response.json(), REJECTION_BODY);
    assert.equal(attestKeyStore.find(device.keyIdBase64), undefined);
  });

  it('rejects an expired nonce', async () => {
    const { app, authority, clock } = await createTestApp();
    const nonce = await requestNonce(app);
    clock.advance(NONCE_TTL_MS);
    const response = await attest(app, FakeDevice.create(authority), nonce);
    assert.equal(response.statusCode, HttpStatus.unauthorized);
  });

  it('rejects a replayed attestation request', async () => {
    const { app, authority } = await createTestApp();
    const device = FakeDevice.create(authority);
    const nonce = await requestNonce(app);
    const attestation = (await device.attest(Buffer.from(nonce))).toString('base64');
    const payload = { keyId: device.keyIdBase64, attestation, nonce };
    const first = await app.inject({ method: 'POST', url: '/v1/attest/ios', payload });
    const replay = await app.inject({ method: 'POST', url: '/v1/attest/ios', payload });
    assert.equal(first.statusCode, HttpStatus.created);
    assert.equal(replay.statusCode, HttpStatus.unauthorized);
  });

  it('rejects a second attestation of a key that is already registered', async () => {
    const { app, authority } = await createTestApp();
    const device = FakeDevice.create(authority);
    await attest(app, device);
    const response = await attest(app, device);
    assert.equal(response.statusCode, HttpStatus.unauthorized);
  });

  it('rejects a device certified by an untrusted root without saying why', async () => {
    const { app, attestKeyStore } = await createTestApp();
    const device = FakeDevice.create(await createTestAuthority(START, { name: 'Attacker' }));
    const response = await attest(app, device);
    assert.equal(response.statusCode, HttpStatus.unauthorized);
    assert.deepEqual(response.json(), REJECTION_BODY);
    assert.equal(attestKeyStore.find(device.keyIdBase64), undefined);
  });

  it('spends the nonce even when verification fails', async () => {
    const { app, nonceStore } = await createTestApp();
    const nonce = await requestNonce(app);
    await attest(app, FakeDevice.create(await createTestAuthority(START, { name: 'Attacker' })), nonce);
    assert.equal(nonceStore.consume(nonce), 'unknown');
  });

  it('answers 400 for a key identifier of the wrong size', async () => {
    const { app } = await createTestApp();
    const nonce = await requestNonce(app);
    const payload = { keyId: Buffer.from('short').toString('base64'), attestation: 'AAAA', nonce };
    const response = await app.inject({ method: 'POST', url: '/v1/attest/ios', payload });
    assert.equal(response.statusCode, HttpStatus.badRequest);
  });

  it('answers 400 when a field is missing', async () => {
    const { app } = await createTestApp();
    const response = await app.inject({ method: 'POST', url: '/v1/attest/ios', payload: { keyId: 'abc' } });
    assert.equal(response.statusCode, HttpStatus.badRequest);
  });
});
