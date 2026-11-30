import { SHA256_LENGTH } from '../crypto/sha256.js';
import { AAGUID_LENGTH } from './appIdentity.js';

const FLAGS_LENGTH = 1;
const COUNTER_LENGTH = 4;
const CREDENTIAL_ID_SIZE_LENGTH = 2;

const COUNTER_OFFSET = SHA256_LENGTH + FLAGS_LENGTH;
const AAGUID_OFFSET = COUNTER_OFFSET + COUNTER_LENGTH;
const CREDENTIAL_ID_SIZE_OFFSET = AAGUID_OFFSET + AAGUID_LENGTH;
const CREDENTIAL_ID_OFFSET = CREDENTIAL_ID_SIZE_OFFSET + CREDENTIAL_ID_SIZE_LENGTH;

export interface AssertionAuthenticatorData {
  rpIdHash: Buffer;
  counter: number;
}

export interface AttestationAuthenticatorData extends AssertionAuthenticatorData {
  aaguid: Buffer;
  credentialId: Buffer;
}

export function parseAssertionAuthenticatorData(data: Buffer): AssertionAuthenticatorData | undefined {
  if (data.length < AAGUID_OFFSET) return undefined;
  return { rpIdHash: data.subarray(0, SHA256_LENGTH), counter: data.readUInt32BE(COUNTER_OFFSET) };
}

export function parseAttestationAuthenticatorData(data: Buffer): AttestationAuthenticatorData | undefined {
  const base = parseAssertionAuthenticatorData(data);
  if (base === undefined || data.length < CREDENTIAL_ID_OFFSET) return undefined;
  const credentialIdEnd = CREDENTIAL_ID_OFFSET + data.readUInt16BE(CREDENTIAL_ID_SIZE_OFFSET);
  if (data.length < credentialIdEnd) return undefined;
  return {
    ...base,
    aaguid: data.subarray(AAGUID_OFFSET, CREDENTIAL_ID_SIZE_OFFSET),
    credentialId: data.subarray(CREDENTIAL_ID_OFFSET, credentialIdEnd),
  };
}
