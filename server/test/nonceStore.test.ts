import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { InMemoryNonceStore, NONCE_BYTES } from '../src/nonce/nonceStore.js';
import { FakeClock } from './support/fakeClock.js';

const START = Date.UTC(2026, 10, 27);
const TTL_MS = 60_000;
const CAPACITY = 2;
const ONE_MS = 1;

function setup(capacity = CAPACITY) {
  const clock = new FakeClock(START);
  return { clock, store: new InMemoryNonceStore(clock, TTL_MS, capacity) };
}

describe('InMemoryNonceStore', () => {
  it('issues a base64url nonce of the configured size that expires after the TTL', () => {
    const { store } = setup();
    const nonce = store.issue();
    assert.ok(nonce);
    assert.equal(Buffer.from(nonce.value, 'base64url').length, NONCE_BYTES);
    assert.match(nonce.value, /^[A-Za-z0-9_-]+$/);
    assert.equal(nonce.expiresAt, START + TTL_MS);
  });

  it('issues a different value each time', () => {
    const { store } = setup();
    assert.notEqual(store.issue()?.value, store.issue()?.value);
  });

  it('consumes a nonce exactly once', () => {
    const { store } = setup();
    const nonce = store.issue();
    assert.ok(nonce);
    assert.equal(store.consume(nonce.value), 'consumed');
    assert.equal(store.consume(nonce.value), 'unknown');
  });

  it('reports a value it never issued as unknown', () => {
    const { store } = setup();
    assert.equal(store.consume('never-issued'), 'unknown');
  });

  it('accepts a nonce until the last millisecond before expiry', () => {
    const { clock, store } = setup();
    const nonce = store.issue();
    assert.ok(nonce);
    clock.advance(TTL_MS - ONE_MS);
    assert.equal(store.consume(nonce.value), 'consumed');
  });

  it('rejects a nonce at its expiry time and forgets it', () => {
    const { clock, store } = setup();
    const nonce = store.issue();
    assert.ok(nonce);
    clock.advance(TTL_MS);
    assert.equal(store.consume(nonce.value), 'expired');
    assert.equal(store.consume(nonce.value), 'unknown');
  });

  it('refuses to issue beyond capacity', () => {
    const { store } = setup();
    assert.ok(store.issue());
    assert.ok(store.issue());
    assert.equal(store.issue(), undefined);
  });

  it('frees capacity when a nonce is consumed', () => {
    const { store } = setup();
    const first = store.issue();
    assert.ok(first);
    assert.ok(store.issue());
    store.consume(first.value);
    assert.ok(store.issue());
  });

  it('frees capacity when outstanding nonces expire', () => {
    const { clock, store } = setup();
    assert.ok(store.issue());
    assert.ok(store.issue());
    clock.advance(TTL_MS);
    assert.ok(store.issue());
    assert.ok(store.issue());
    assert.equal(store.issue(), undefined);
  });

  it('keeps live nonces when evicting expired ones', () => {
    const { clock, store } = setup();
    assert.ok(store.issue());
    clock.advance(TTL_MS - ONE_MS);
    const live = store.issue();
    assert.ok(live);
    clock.advance(ONE_MS);
    assert.ok(store.issue());
    assert.equal(store.consume(live.value), 'consumed');
  });
});
