import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { createPayloadValidator } from '../src/payload/payloadValidator.js';

const EXAMPLES = ['ios-signup.v1.json', 'android-signup.v1.json'] as const;
const UNSUPPORTED_SCHEMA_VERSION = 2;

function example(name: (typeof EXAMPLES)[number]): Record<string, any> {
  return JSON.parse(readFileSync(new URL(`../../schema/examples/${name}`, import.meta.url), 'utf8'));
}

describe('payload schema v1', () => {
  const validate = createPayloadValidator();

  for (const name of EXAMPLES) {
    it(`accepts ${name}`, () => {
      assert.deepEqual(validate(example(name)), { valid: true });
    });
  }

  it('ignores fields it does not know', () => {
    const payload = { ...example('ios-signup.v1.json'), addedInALaterSdk: { anything: 1 } };
    assert.deepEqual(validate(payload), { valid: true });
  });

  it('accepts integrity checks the server has never heard of', () => {
    const payload = example('ios-signup.v1.json');
    payload.integrity.checkAddedLater = true;
    assert.deepEqual(validate(payload), { valid: true });
  });

  it('accepts null for a check that could not run and for a missing vendor identifier', () => {
    const payload = example('ios-signup.v1.json');
    payload.integrity.debuggerAttached = null;
    payload.identifiers.vendorScopedId = null;
    assert.deepEqual(validate(payload), { valid: true });
  });

  it('accepts a payload without behavior data', () => {
    const payload = example('ios-signup.v1.json');
    delete payload.behavior;
    assert.deepEqual(validate(payload), { valid: true });
  });

  it('rejects an integrity value that is not true, false or null', () => {
    const payload = example('ios-signup.v1.json');
    payload.integrity.debuggerAttached = 'no';
    assert.equal(validate(payload).valid, false);
  });

  it('rejects another schema version', () => {
    const payload = { ...example('ios-signup.v1.json'), schemaVersion: UNSUPPORTED_SCHEMA_VERSION };
    assert.equal(validate(payload).valid, false);
  });

  it('rejects a missing nonce and names the problem', () => {
    const payload = example('android-signup.v1.json');
    delete payload.nonce;
    const result = validate(payload);
    assert.equal(result.valid, false);
    assert.ok(!result.valid && result.errors.some((error) => error.includes('nonce')));
  });

  it('rejects a nonce of the wrong length', () => {
    const payload = { ...example('ios-signup.v1.json'), nonce: 'too-short' };
    assert.equal(validate(payload).valid, false);
  });

  it('rejects a timestamp that is not UTC', () => {
    const payload = { ...example('ios-signup.v1.json'), clientTimestamp: '2026-11-27T10:04:05-05:00' };
    assert.equal(validate(payload).valid, false);
  });

  it('rejects an install identifier that is not a UUID', () => {
    const payload = example('ios-signup.v1.json');
    payload.identifiers.installId = 'not-a-uuid';
    assert.equal(validate(payload).valid, false);
  });
});
