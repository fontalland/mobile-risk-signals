import { sha256 } from '../crypto/sha256.js';

export const AAGUID_LENGTH = 16;

export const APP_ATTEST_ENVIRONMENTS = ['production', 'development'] as const;
export type AppAttestEnvironment = (typeof APP_ATTEST_ENVIRONMENTS)[number];

const PRODUCTION_AAGUID_PREFIX = Buffer.from('appattest');

const AAGUID_BY_ENVIRONMENT: Record<AppAttestEnvironment, Buffer> = {
  development: Buffer.from('appattestdevelop'),
  production: Buffer.concat([PRODUCTION_AAGUID_PREFIX, Buffer.alloc(AAGUID_LENGTH - PRODUCTION_AAGUID_PREFIX.length)]),
};

export interface AppIdentity {
  appIdHash: Buffer;
  aaguid: Buffer;
}

export function appIdentity(teamId: string, bundleId: string, environment: AppAttestEnvironment): AppIdentity {
  return {
    appIdHash: sha256(Buffer.from(`${teamId}.${bundleId}`)),
    aaguid: AAGUID_BY_ENVIRONMENT[environment],
  };
}
