import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildApp } from '../src/app.js';
import { HttpStatus, MILLISECONDS_PER_SECOND } from '../src/http.js';
import { InMemoryNonceStore } from '../src/nonce/nonceStore.js';
import { FakeClock } from './support/fakeClock.js';

const START = Date.UTC(2026, 10, 27);
const TTL_SECONDS = 90;
const TTL_MS = TTL_SECONDS * MILLISECONDS_PER_SECOND;
const SINGLE_NONCE_CAPACITY = 1;
const AMPLE_CAPACITY = 10;

function setup(capacity: number) {
  const clock = new FakeClock(START);
  const nonceStore = new InMemoryNonceStore(clock, TTL_MS, capacity);
  return { clock, nonceStore, app: buildApp({ nonceStore, nonceTtlMs: TTL_MS }) };
}

describe('POST /v1/nonce', () => {
  it('returns a nonce that the store accepts once', async () => {
    const { app, nonceStore } = setup(AMPLE_CAPACITY);
    const response = await app.inject({ method: 'POST', url: '/v1/nonce' });
    assert.equal(response.statusCode, HttpStatus.created);
    assert.equal(response.headers['cache-control'], 'no-store');
    const body = response.json<{ nonce: string; expiresAt: string }>();
    assert.equal(body.expiresAt, new Date(START + TTL_MS).toISOString());
    assert.equal(nonceStore.consume(body.nonce), 'consumed');
    assert.equal(nonceStore.consume(body.nonce), 'unknown');
  });

  it('answers 503 with a retry hint when no nonce can be issued', async () => {
    const { app } = setup(SINGLE_NONCE_CAPACITY);
    await app.inject({ method: 'POST', url: '/v1/nonce' });
    const response = await app.inject({ method: 'POST', url: '/v1/nonce' });
    assert.equal(response.statusCode, HttpStatus.serviceUnavailable);
    assert.equal(response.headers['retry-after'], String(TTL_SECONDS));
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.deepEqual(response.json(), { error: 'nonce_capacity_exhausted' });
  });

  it('issues again once the outstanding nonce has expired', async () => {
    const { app, clock } = setup(SINGLE_NONCE_CAPACITY);
    await app.inject({ method: 'POST', url: '/v1/nonce' });
    clock.advance(TTL_MS);
    const response = await app.inject({ method: 'POST', url: '/v1/nonce' });
    assert.equal(response.statusCode, HttpStatus.created);
  });
});

describe('GET /healthz', () => {
  it('reports ok', async () => {
    const { app } = setup(AMPLE_CAPACITY);
    const response = await app.inject({ method: 'GET', url: '/healthz' });
    assert.equal(response.statusCode, HttpStatus.ok);
    assert.deepEqual(response.json(), { status: 'ok' });
  });
});
