import { APP_ATTEST_ENVIRONMENTS, type AppAttestEnvironment } from './appattest/appIdentity.js';
import { MILLISECONDS_PER_SECOND } from './http.js';

const DEFAULT_PORT = 8080;
const DEFAULT_NONCE_TTL_SECONDS = 120;
const DEFAULT_NONCE_CAPACITY = 10_000;
const DEFAULT_IDEMPOTENCY_TTL_SECONDS = 86_400;
const DEFAULT_APP_ATTEST_ENVIRONMENT: AppAttestEnvironment = 'production';
const TEAM_ID_PATTERN = /^[A-Z0-9]{10}$/;
const BUNDLE_ID_PATTERN = /^[A-Za-z0-9.-]+$/;

export interface Config {
  port: number;
  nonceTtlMs: number;
  nonceCapacity: number;
  idempotencyTtlMs: number;
  appleTeamId: string;
  iosBundleId: string;
  appAttestEnvironment: AppAttestEnvironment;
  appleRootCaPath: string | undefined;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  return {
    port: positiveInteger(env, 'PORT', DEFAULT_PORT),
    nonceTtlMs: positiveInteger(env, 'NONCE_TTL_SECONDS', DEFAULT_NONCE_TTL_SECONDS) * MILLISECONDS_PER_SECOND,
    nonceCapacity: positiveInteger(env, 'NONCE_CAPACITY', DEFAULT_NONCE_CAPACITY),
    idempotencyTtlMs:
      positiveInteger(env, 'IDEMPOTENCY_TTL_SECONDS', DEFAULT_IDEMPOTENCY_TTL_SECONDS) * MILLISECONDS_PER_SECOND,
    appleTeamId: required(env, 'APPLE_TEAM_ID', TEAM_ID_PATTERN),
    iosBundleId: required(env, 'IOS_BUNDLE_ID', BUNDLE_ID_PATTERN),
    appAttestEnvironment: appAttestEnvironment(env),
    appleRootCaPath: optional(env, 'APPLE_APP_ATTEST_ROOT_CA_PATH'),
  };
}

function optional(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const raw = env[name];
  return raw === undefined || raw === '' ? undefined : raw;
}

function positiveInteger(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = optional(env, name);
  if (raw === undefined) return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive integer, received "${raw}"`);
  }
  return value;
}

function required(env: NodeJS.ProcessEnv, name: string, pattern: RegExp): string {
  const raw = optional(env, name);
  if (raw === undefined) throw new Error(`${name} is required`);
  if (!pattern.test(raw)) throw new Error(`${name} has an invalid format, received "${raw}"`);
  return raw;
}

function appAttestEnvironment(env: NodeJS.ProcessEnv): AppAttestEnvironment {
  const raw = optional(env, 'APP_ATTEST_ENVIRONMENT');
  if (raw === undefined) return DEFAULT_APP_ATTEST_ENVIRONMENT;
  const match = APP_ATTEST_ENVIRONMENTS.find((environment) => environment === raw);
  if (match === undefined) {
    throw new Error(`APP_ATTEST_ENVIRONMENT must be one of ${APP_ATTEST_ENVIRONMENTS.join(', ')}, received "${raw}"`);
  }
  return match;
}
