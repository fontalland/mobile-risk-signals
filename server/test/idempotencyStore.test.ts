import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { InMemoryIdempotencyStore } from '../src/idempotency/idempotencyStore.js';
import { FakeClock } from './support/fakeClock.js';

const START = Date.UTC(2026, 10, 27);
const TTL_MS = 60_000;
const ONE_MS = 1;
const RESULT = { eventId: 'event-1' };

function setup() {
  const clock = new FakeClock(START);
  return { clock, store: new InMemoryIdempotencyStore<typeof RESULT>(clock, TTL_MS) };
}

describe('InMemoryIdempotencyStore', () => {
  it('starts a key it has not seen', () => {
    assert.deepEqual(setup().store.begin('a'), { status: 'started' });
  });

  it('reports a key that is still being processed', () => {
    const { store } = setup();
    store.begin('a');
    assert.deepEqual(store.begin('a'), { status: 'in_progress' });
  });

  it('returns the stored result for a completed key', () => {
    const { store } = setup();
    store.begin('a');
    store.complete('a', RESULT);
    assert.deepEqual(store.begin('a'), { status: 'completed', result: RESULT });
    assert.deepEqual(store.begin('a'), { status: 'completed', result: RESULT });
  });

  it('keeps keys independent', () => {
    const { store } = setup();
    store.begin('a');
    store.complete('a', RESULT);
    assert.deepEqual(store.begin('b'), { status: 'started' });
  });

  it('lets an abandoned key start again', () => {
    const { store } = setup();
    store.begin('a');
    store.abandon('a');
    assert.deepEqual(store.begin('a'), { status: 'started' });
  });

  it('remembers a result until the window closes, then starts fresh', () => {
    const { clock, store } = setup();
    store.begin('a');
    store.complete('a', RESULT);
    clock.advance(TTL_MS - ONE_MS);
    assert.deepEqual(store.begin('a'), { status: 'completed', result: RESULT });
    clock.advance(ONE_MS);
    assert.deepEqual(store.begin('a'), { status: 'started' });
  });

  it('does not extend the window when the result is stored', () => {
    const { clock, store } = setup();
    store.begin('a');
    clock.advance(TTL_MS - ONE_MS);
    store.complete('a', RESULT);
    clock.advance(ONE_MS);
    assert.deepEqual(store.begin('a'), { status: 'started' });
  });

  it('ignores a result that arrives after the window closed', () => {
    const { clock, store } = setup();
    store.begin('a');
    clock.advance(TTL_MS);
    store.complete('a', RESULT);
    assert.deepEqual(store.begin('a'), { status: 'started' });
  });
});
