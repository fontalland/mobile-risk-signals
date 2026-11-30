import { MILLISECONDS_PER_SECOND } from './http.js';

const DEFAULT_PORT = 8080;
const DEFAULT_NONCE_TTL_SECONDS = 120;
const DEFAULT_NONCE_CAPACITY = 10_000;

export interface Config {
  port: number;
  nonceTtlMs: number;
  nonceCapacity: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  return {
    port: positiveInteger(env, 'PORT', DEFAULT_PORT),
    nonceTtlMs: positiveInteger(env, 'NONCE_TTL_SECONDS', DEFAULT_NONCE_TTL_SECONDS) * MILLISECONDS_PER_SECOND,
    nonceCapacity: positiveInteger(env, 'NONCE_CAPACITY', DEFAULT_NONCE_CAPACITY),
  };
}

function positiveInteger(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive integer, received "${raw}"`);
  }
  return value;
}
