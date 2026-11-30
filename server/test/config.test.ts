import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { loadConfig } from '../src/config.js';
import { MILLISECONDS_PER_SECOND } from '../src/http.js';

describe('loadConfig', () => {
  it('uses defaults when nothing is set', () => {
    const config = loadConfig({});
    assert.ok(config.port > 0);
    assert.ok(config.nonceTtlMs > 0);
    assert.ok(config.nonceCapacity > 0);
  });

  it('reads overrides and converts the TTL to milliseconds', () => {
    const config = loadConfig({ PORT: '9000', NONCE_TTL_SECONDS: '30', NONCE_CAPACITY: '5' });
    assert.deepEqual(config, { port: 9000, nonceTtlMs: 30 * MILLISECONDS_PER_SECOND, nonceCapacity: 5 });
  });

  it('treats an empty value as unset', () => {
    assert.equal(loadConfig({ PORT: '' }).port, loadConfig({}).port);
  });

  for (const invalid of ['0', '-1', '1.5', 'abc']) {
    it(`rejects "${invalid}"`, () => {
      assert.throws(() => loadConfig({ NONCE_CAPACITY: invalid }), /NONCE_CAPACITY must be a positive integer/);
    });
  }
});
