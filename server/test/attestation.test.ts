import assert from 'node:assert/strict';
import { before, describe, it } from 'node:test';
import { encode } from 'cbor-x';
import { appIdentity } from '../src/appattest/appIdentity.js';
import { type AttestationFailure, type AttestationVerifier, createAttestationVerifier } from '../src/appattest/attestation.js';
import {
  type AttestOverrides,
  FakeDevice,
  TEST_BUNDLE_ID,
  TEST_IDENTITY,
  TEST_TEAM_ID,
  type TestAuthority,
  createTestAuthority,
} from './support/appAttest.js';
import { FakeClock } from './support/fakeClock.js';

const START = Date.UTC(2026, 10, 27);
const ONE_MS = 1;
const CHALLENGE = Buffer.from('server-issued-challenge');
const OTHER_CHALLENGE = Buffer.from('a-different-challenge');
const NON_ZERO_COUNTER = 1;
const WRONG_NONCE = Buffer.alloc(32, 7);
const WRONG_CREDENTIAL_ID = Buffer.alloc(32, 9);

describe('App Attest attestation', () => {
  let authority: TestAuthority;
  let clock: FakeClock;
  let verifier: AttestationVerifier;

  before(async () => {
    authority = await createTestAuthority(START);
  });

  function setup() {
    clock = new FakeClock(START);
    verifier = createAttestationVerifier({ trustedRoot: authority.root, identity: TEST_IDENTITY, clock });
    return FakeDevice.create(authority);
  }

  async function failure(device: FakeDevice, overrides: AttestOverrides): Promise<AttestationFailure | undefined> {
    const attestation = await device.attest(CHALLENGE, overrides);
    const result = await verifier.verify({ keyId: device.keyId, attestation, challenge: CHALLENGE });
    return result.ok ? undefined : result.reason;
  }

  it('accepts a genuine attestation and returns the public key and receipt', async () => {
    const device = setup();
    const attestation = await device.attest(CHALLENGE);
    const result = await verifier.verify({ keyId: device.keyId, attestation, challenge: CHALLENGE });
    assert.ok(result.ok);
    assert.ok(result.publicKeySpki.length > 0);
    assert.ok(result.receipt.length > 0);
  });

  it('rejects bytes that are not an attestation object', async () => {
    setup();
    for (const attestation of [Buffer.from('not cbor'), encode({ fmt: 'apple-appattest' }), encode([1, 2, 3])]) {
      const result = await verifier.verify({ keyId: Buffer.alloc(32), attestation, challenge: CHALLENGE });
      assert.deepEqual(result, { ok: false, reason: 'malformed_attestation' });
    }
  });

  it('rejects a certificate entry that is not a certificate', async () => {
    setup();
    const attestation = encode({
      fmt: 'apple-appattest',
      attStmt: { x5c: [Buffer.from('garbage')], receipt: Buffer.alloc(1) },
      authData: Buffer.alloc(1),
    });
    const result = await verifier.verify({ keyId: Buffer.alloc(32), attestation, challenge: CHALLENGE });
    assert.deepEqual(result, { ok: false, reason: 'malformed_attestation' });
  });

  it('rejects another attestation format', async () => {
    assert.equal(await failure(setup(), { format: 'packed' }), 'unsupported_format');
  });

  it('rejects a chain issued by a different root', async () => {
    setup();
    const otherAuthority = await createTestAuthority(START, { name: 'Attacker' });
    const device = FakeDevice.create(otherAuthority);
    assert.equal(await failure(device, {}), 'untrusted_certificate_chain');
  });

  it('rejects a chain that reuses the trusted names but not the trusted keys', async () => {
    setup();
    const impostor = await createTestAuthority(START);
    assert.equal(await failure(FakeDevice.create(impostor), {}), 'untrusted_certificate_chain');
  });

  it('rejects an intermediate that is not a certificate authority', async () => {
    const weakAuthority = await createTestAuthority(START, { intermediateIsCertificateAuthority: false });
    clock = new FakeClock(START);
    verifier = createAttestationVerifier({ trustedRoot: weakAuthority.root, identity: TEST_IDENTITY, clock });
    assert.equal(await failure(FakeDevice.create(weakAuthority), {}), 'untrusted_certificate_chain');
  });

  it('accepts the chain until the instant before expiry and rejects it from expiry on', async () => {
    const device = setup();
    const attestation = await device.attest(CHALLENGE);
    clock.advance(authority.validUntil.getTime() - START - ONE_MS);
    assert.ok((await verifier.verify({ keyId: device.keyId, attestation, challenge: CHALLENGE })).ok);
    clock.advance(ONE_MS);
    assert.deepEqual(await verifier.verify({ keyId: device.keyId, attestation, challenge: CHALLENGE }), {
      ok: false,
      reason: 'untrusted_certificate_chain',
    });
  });

  it('rejects an attestation made for a different challenge', async () => {
    const device = setup();
    const attestation = await device.attest(OTHER_CHALLENGE);
    const result = await verifier.verify({ keyId: device.keyId, attestation, challenge: CHALLENGE });
    assert.deepEqual(result, { ok: false, reason: 'nonce_mismatch' });
  });

  it('rejects a certificate that carries the wrong nonce or none', async () => {
    assert.equal(await failure(setup(), { certifiedNonce: WRONG_NONCE }), 'nonce_mismatch');
    assert.equal(await failure(setup(), { includeNonceExtension: false }), 'nonce_mismatch');
  });

  it('rejects the chain before it becomes valid', async () => {
    const device = setup();
    const attestation = await device.attest(CHALLENGE);
    clock.advance(authority.validFrom.getTime() - START);
    assert.deepEqual(await verifier.verify({ keyId: device.keyId, attestation, challenge: CHALLENGE }), {
      ok: false,
      reason: 'untrusted_certificate_chain',
    });
  });

  it('rejects a key identifier that does not match the certified key', async () => {
    const device = setup();
    const attestation = await device.attest(CHALLENGE);
    const result = await verifier.verify({ keyId: FakeDevice.create(authority).keyId, attestation, challenge: CHALLENGE });
    assert.deepEqual(result, { ok: false, reason: 'key_id_mismatch' });
  });

  it('rejects an attestation from another app', async () => {
    const otherApp = appIdentity(TEST_TEAM_ID, 'com.example.clone', 'production');
    assert.equal(await failure(setup(), { identity: otherApp }), 'app_identity_mismatch');
  });

  it('rejects an attestation from another team', async () => {
    const otherTeam = appIdentity('Z9Y8X7W6V5', TEST_BUNDLE_ID, 'production');
    assert.equal(await failure(setup(), { identity: otherTeam }), 'app_identity_mismatch');
  });

  it('rejects a counter that is not zero', async () => {
    assert.equal(await failure(setup(), { counter: NON_ZERO_COUNTER }), 'counter_not_zero');
  });

  it('rejects a development attestation in production', async () => {
    const development = appIdentity(TEST_TEAM_ID, TEST_BUNDLE_ID, 'development');
    assert.equal(await failure(setup(), { identity: development }), 'environment_mismatch');
  });

  it('accepts a development attestation when configured for development', async () => {
    const development = appIdentity(TEST_TEAM_ID, TEST_BUNDLE_ID, 'development');
    const device = setup();
    verifier = createAttestationVerifier({ trustedRoot: authority.root, identity: development, clock });
    const attestation = await device.attest(CHALLENGE, { identity: development });
    assert.ok((await verifier.verify({ keyId: device.keyId, attestation, challenge: CHALLENGE })).ok);
  });

  it('rejects a credential identifier that differs from the key identifier', async () => {
    assert.equal(await failure(setup(), { credentialId: WRONG_CREDENTIAL_ID }), 'credential_id_mismatch');
  });
});
