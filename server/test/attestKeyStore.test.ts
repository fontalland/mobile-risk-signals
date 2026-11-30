import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { InMemoryAttestKeyStore } from '../src/appattest/attestKeyStore.js';

const KEY = { keyId: 'key-a', publicKeySpki: Buffer.from('spki'), receipt: Buffer.from('receipt') };
const FIRST = 1;
const LATER = 5;

describe('InMemoryAttestKeyStore', () => {
  it('registers a key once with a zero counter', () => {
    const store = new InMemoryAttestKeyStore();
    assert.equal(store.register(KEY), true);
    assert.equal(store.register(KEY), false);
    assert.equal(store.find(KEY.keyId)?.counter, 0);
  });

  it('finds nothing for an unknown key', () => {
    assert.equal(new InMemoryAttestKeyStore().find('missing'), undefined);
  });

  it('advances only to a strictly greater counter', () => {
    const store = new InMemoryAttestKeyStore();
    store.register(KEY);
    assert.equal(store.advanceCounter(KEY.keyId, LATER), true);
    assert.equal(store.advanceCounter(KEY.keyId, LATER), false);
    assert.equal(store.advanceCounter(KEY.keyId, FIRST), false);
    assert.equal(store.find(KEY.keyId)?.counter, LATER);
  });

  it('accepts a counter that skips ahead', () => {
    const store = new InMemoryAttestKeyStore();
    store.register(KEY);
    assert.equal(store.advanceCounter(KEY.keyId, FIRST), true);
    assert.equal(store.advanceCounter(KEY.keyId, LATER), true);
  });

  it('does not advance a key it does not know', () => {
    assert.equal(new InMemoryAttestKeyStore().advanceCounter('missing', FIRST), false);
  });
});
