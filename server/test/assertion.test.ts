import assert from 'node:assert/strict';
import { before, describe, it } from 'node:test';
import { decode, encode } from 'cbor-x';
import { appIdentity } from '../src/appattest/appIdentity.js';
import { verifyAssertion } from '../src/appattest/assertion.js';
import { createAttestationVerifier } from '../src/appattest/attestation.js';
import { FakeDevice, TEST_IDENTITY, TEST_TEAM_ID, type TestAuthority, createTestAuthority } from './support/appAttest.js';
import { FakeClock } from './support/fakeClock.js';

const START = Date.UTC(2026, 10, 27);
const CHALLENGE = Buffer.from('server-issued-challenge');
const BODY = Buffer.from('{"action":"signup","amount":100}');
const TAMPERED_BODY = Buffer.from('{"action":"signup","amount":999}');
const FIRST_COUNTER = 1;
const EXPLICIT_COUNTER = 41;

describe('App Attest assertion', () => {
  let authority: TestAuthority;

  before(async () => {
    authority = await createTestAuthority(START);
  });

  async function attestedDevice() {
    const device = FakeDevice.create(authority);
    const verifier = createAttestationVerifier({
      trustedRoot: authority.root,
      identity: TEST_IDENTITY,
      clock: new FakeClock(START),
    });
    const result = await verifier.verify({
      keyId: device.keyId,
      attestation: await device.attest(CHALLENGE),
      challenge: CHALLENGE,
    });
    assert.ok(result.ok);
    return { device, publicKeySpki: result.publicKeySpki };
  }

  it('accepts a signed request and reports its counter', async () => {
    const { device, publicKeySpki } = await attestedDevice();
    const result = verifyAssertion({ assertion: device.assert(BODY), clientData: BODY, publicKeySpki, identity: TEST_IDENTITY });
    assert.deepEqual(result, { ok: true, counter: FIRST_COUNTER });
  });

  it('reports the counter the device signed', async () => {
    const { device, publicKeySpki } = await attestedDevice();
    const assertion = device.assert(BODY, { counter: EXPLICIT_COUNTER });
    const result = verifyAssertion({ assertion, clientData: BODY, publicKeySpki, identity: TEST_IDENTITY });
    assert.deepEqual(result, { ok: true, counter: EXPLICIT_COUNTER });
  });

  it('rejects a body that changed after signing', async () => {
    const { device, publicKeySpki } = await attestedDevice();
    const result = verifyAssertion({
      assertion: device.assert(BODY),
      clientData: TAMPERED_BODY,
      publicKeySpki,
      identity: TEST_IDENTITY,
    });
    assert.deepEqual(result, { ok: false, reason: 'invalid_signature' });
  });

  it('rejects an assertion signed by another device', async () => {
    const { publicKeySpki } = await attestedDevice();
    const other = FakeDevice.create(authority);
    const result = verifyAssertion({ assertion: other.assert(BODY), clientData: BODY, publicKeySpki, identity: TEST_IDENTITY });
    assert.deepEqual(result, { ok: false, reason: 'invalid_signature' });
  });

  it('rejects a counter rewritten after signing', async () => {
    const { device, publicKeySpki } = await attestedDevice();
    const original = decode(device.assert(BODY)) as { signature: Buffer; authenticatorData: Buffer };
    const authenticatorData = Buffer.from(original.authenticatorData);
    authenticatorData.writeUInt32BE(EXPLICIT_COUNTER, authenticatorData.length - 4);
    const assertion = encode({ signature: original.signature, authenticatorData });
    const result = verifyAssertion({ assertion, clientData: BODY, publicKeySpki, identity: TEST_IDENTITY });
    assert.deepEqual(result, { ok: false, reason: 'invalid_signature' });
  });

  it('rejects a valid signature made for another app', async () => {
    const { device, publicKeySpki } = await attestedDevice();
    const otherApp = appIdentity(TEST_TEAM_ID, 'com.example.clone', 'production');
    const assertion = device.assert(BODY, { identity: otherApp });
    const result = verifyAssertion({ assertion, clientData: BODY, publicKeySpki, identity: TEST_IDENTITY });
    assert.deepEqual(result, { ok: false, reason: 'app_identity_mismatch' });
  });

  it('rejects bytes that are not an assertion', async () => {
    const { publicKeySpki } = await attestedDevice();
    const candidates = [
      Buffer.from('not cbor'),
      encode({ signature: Buffer.alloc(8) }),
      encode({ signature: Buffer.alloc(8), authenticatorData: Buffer.alloc(3) }),
    ];
    for (const assertion of candidates) {
      const result = verifyAssertion({ assertion, clientData: BODY, publicKeySpki, identity: TEST_IDENTITY });
      assert.deepEqual(result, { ok: false, reason: 'malformed_assertion' });
    }
  });

  it('rejects a signature that is not valid DER', async () => {
    const { device, publicKeySpki } = await attestedDevice();
    const original = decode(device.assert(BODY)) as { authenticatorData: Buffer };
    const assertion = encode({ signature: Buffer.from('garbage'), authenticatorData: original.authenticatorData });
    const result = verifyAssertion({ assertion, clientData: BODY, publicKeySpki, identity: TEST_IDENTITY });
    assert.deepEqual(result, { ok: false, reason: 'invalid_signature' });
  });
});
