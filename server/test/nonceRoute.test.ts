import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { HttpStatus, MILLISECONDS_PER_SECOND } from '../src/http.js';
import { NONCE_TTL_MS, START, createTestApp } from './support/testApp.js';

const SINGLE_NONCE_CAPACITY = 1;

describe('POST /v1/nonce', () => {
  it('returns a nonce that the store accepts once', async () => {
    const { app, nonceStore } = await createTestApp();
    const response = await app.inject({ method: 'POST', url: '/v1/nonce' });
    assert.equal(response.statusCode, HttpStatus.created);
    assert.equal(response.headers['cache-control'], 'no-store');
    const body = response.json<{ nonce: string; expiresAt: string }>();
    assert.equal(body.expiresAt, new Date(START + NONCE_TTL_MS).toISOString());
    assert.equal(nonceStore.consume(body.nonce), 'consumed');
    assert.equal(nonceStore.consume(body.nonce), 'unknown');
  });

  it('answers 503 with a retry hint when no nonce can be issued', async () => {
    const { app } = await createTestApp(SINGLE_NONCE_CAPACITY);
    await app.inject({ method: 'POST', url: '/v1/nonce' });
    const response = await app.inject({ method: 'POST', url: '/v1/nonce' });
    assert.equal(response.statusCode, HttpStatus.serviceUnavailable);
    assert.equal(response.headers['retry-after'], String(NONCE_TTL_MS / MILLISECONDS_PER_SECOND));
    assert.equal(response.headers['cache-control'], 'no-store');
    assert.deepEqual(response.json(), { error: 'nonce_capacity_exhausted' });
  });

  it('issues again once the outstanding nonce has expired', async () => {
    const { app, clock } = await createTestApp(SINGLE_NONCE_CAPACITY);
    await app.inject({ method: 'POST', url: '/v1/nonce' });
    clock.advance(NONCE_TTL_MS);
    const response = await app.inject({ method: 'POST', url: '/v1/nonce' });
    assert.equal(response.statusCode, HttpStatus.created);
  });
});

describe('GET /healthz', () => {
  it('reports ok', async () => {
    const { app } = await createTestApp();
    const response = await app.inject({ method: 'GET', url: '/healthz' });
    assert.equal(response.statusCode, HttpStatus.ok);
    assert.deepEqual(response.json(), { status: 'ok' });
  });
});
