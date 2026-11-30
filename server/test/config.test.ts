import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { loadConfig } from '../src/config.js';
import { MILLISECONDS_PER_SECOND } from '../src/http.js';

const REQUIRED = { APPLE_TEAM_ID: 'A1B2C3D4E5', IOS_BUNDLE_ID: 'com.example.riskdemo' };

describe('loadConfig', () => {
  it('uses defaults for everything except the app identity', () => {
    const config = loadConfig(REQUIRED);
    assert.ok(config.port > 0);
    assert.ok(config.nonceTtlMs > 0);
    assert.ok(config.nonceCapacity > 0);
    assert.ok(config.idempotencyTtlMs > config.nonceTtlMs);
    assert.equal(config.appleTeamId, REQUIRED.APPLE_TEAM_ID);
    assert.equal(config.iosBundleId, REQUIRED.IOS_BUNDLE_ID);
    assert.equal(config.appAttestEnvironment, 'production');
    assert.equal(config.appleRootCaPath, undefined);
  });

  it('reads overrides and converts durations to milliseconds', () => {
    const config = loadConfig({
      ...REQUIRED,
      PORT: '9000',
      NONCE_TTL_SECONDS: '30',
      NONCE_CAPACITY: '5',
      IDEMPOTENCY_TTL_SECONDS: '600',
      APP_ATTEST_ENVIRONMENT: 'development',
      APPLE_APP_ATTEST_ROOT_CA_PATH: '/etc/roots/apple.pem',
    });
    assert.deepEqual(config, {
      port: 9000,
      nonceTtlMs: 30 * MILLISECONDS_PER_SECOND,
      nonceCapacity: 5,
      idempotencyTtlMs: 600 * MILLISECONDS_PER_SECOND,
      appleTeamId: REQUIRED.APPLE_TEAM_ID,
      iosBundleId: REQUIRED.IOS_BUNDLE_ID,
      appAttestEnvironment: 'development',
      appleRootCaPath: '/etc/roots/apple.pem',
    });
  });

  it('treats an empty value as unset', () => {
    assert.equal(loadConfig({ ...REQUIRED, PORT: '' }).port, loadConfig(REQUIRED).port);
  });

  for (const invalid of ['0', '-1', '1.5', 'abc']) {
    it(`rejects "${invalid}" as a count`, () => {
      assert.throws(
        () => loadConfig({ ...REQUIRED, NONCE_CAPACITY: invalid }),
        /NONCE_CAPACITY must be a positive integer/,
      );
    });
  }

  it('requires the team identifier and the bundle identifier', () => {
    assert.throws(() => loadConfig({ IOS_BUNDLE_ID: REQUIRED.IOS_BUNDLE_ID }), /APPLE_TEAM_ID is required/);
    assert.throws(() => loadConfig({ APPLE_TEAM_ID: REQUIRED.APPLE_TEAM_ID }), /IOS_BUNDLE_ID is required/);
  });

  it('rejects a malformed team identifier', () => {
    assert.throws(() => loadConfig({ ...REQUIRED, APPLE_TEAM_ID: 'short' }), /APPLE_TEAM_ID has an invalid format/);
  });

  it('rejects an unknown App Attest environment', () => {
    assert.throws(
      () => loadConfig({ ...REQUIRED, APP_ATTEST_ENVIRONMENT: 'staging' }),
      /APP_ATTEST_ENVIRONMENT must be one of production, development/,
    );
  });
});
