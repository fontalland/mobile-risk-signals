import { createPublicKey, verify } from 'node:crypto';
import { sha256 } from '../crypto/sha256.js';
import type { AppIdentity } from './appIdentity.js';
import { parseAssertionAuthenticatorData } from './authenticatorData.js';
import { asBuffer, decodeCborMap } from './cbor.js';

const SIGNATURE_DIGEST = 'sha256';

export type AssertionFailure = 'malformed_assertion' | 'invalid_signature' | 'app_identity_mismatch';

export type AssertionResult = { ok: true; counter: number } | { ok: false; reason: AssertionFailure };

export interface AssertionInput {
  assertion: Buffer;
  clientData: Buffer;
  publicKeySpki: Buffer;
  identity: AppIdentity;
}

export function verifyAssertion({ assertion, clientData, publicKeySpki, identity }: AssertionInput): AssertionResult {
  const decoded = decodeCborMap(assertion);
  const signature = asBuffer(decoded?.signature);
  const rawAuthData = asBuffer(decoded?.authenticatorData);
  if (signature === undefined || rawAuthData === undefined) return { ok: false, reason: 'malformed_assertion' };
  const authData = parseAssertionAuthenticatorData(rawAuthData);
  if (authData === undefined) return { ok: false, reason: 'malformed_assertion' };

  // The device signs the nonce with ECDSA-SHA256, so verification hashes the nonce once more.
  const nonce = sha256(rawAuthData, sha256(clientData));
  if (!signatureIsValid(nonce, publicKeySpki, signature)) return { ok: false, reason: 'invalid_signature' };
  if (!authData.rpIdHash.equals(identity.appIdHash)) return { ok: false, reason: 'app_identity_mismatch' };

  return { ok: true, counter: authData.counter };
}

function signatureIsValid(message: Buffer, publicKeySpki: Buffer, signature: Buffer): boolean {
  try {
    const publicKey = createPublicKey({ key: publicKeySpki, format: 'der', type: 'spki' });
    return verify(SIGNATURE_DIGEST, message, publicKey, signature);
  } catch {
    return false;
  }
}
