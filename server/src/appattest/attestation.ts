import { createPublicKey } from 'node:crypto';
import type { Clock } from '../clock.js';
import { SHA256_LENGTH, sha256 } from '../crypto/sha256.js';
import type { AppIdentity } from './appIdentity.js';
import { parseAttestationAuthenticatorData } from './authenticatorData.js';
import { asBuffer, decodeCborMap, isRecord } from './cbor.js';
import { x509 } from './x509.js';

const APP_ATTEST_FORMAT = 'apple-appattest';
const NONCE_EXTENSION_OID = '1.2.840.113635.100.8.2';
// DER header of SEQUENCE { [1] EXPLICIT OCTET STRING } wrapping a 32-byte value.
const NONCE_EXTENSION_HEADER = Buffer.from([0x30, 0x24, 0xa1, 0x22, 0x04, 0x20]);
const UNCOMPRESSED_POINT_MARKER = Buffer.from([0x04]);
const ATTESTED_KEY_CURVE = 'P-256';
const INITIAL_COUNTER = 0;

export type AttestationFailure =
  | 'malformed_attestation'
  | 'unsupported_format'
  | 'untrusted_certificate_chain'
  | 'nonce_mismatch'
  | 'unsupported_key'
  | 'key_id_mismatch'
  | 'app_identity_mismatch'
  | 'counter_not_zero'
  | 'environment_mismatch'
  | 'credential_id_mismatch';

export type AttestationResult =
  | { ok: true; publicKeySpki: Buffer; receipt: Buffer }
  | { ok: false; reason: AttestationFailure };

export interface AttestationInput {
  keyId: Buffer;
  attestation: Buffer;
  challenge: Buffer;
}

export interface AttestationVerifier {
  verify(input: AttestationInput): Promise<AttestationResult>;
}

export interface AttestationVerifierDependencies {
  trustedRoot: x509.X509Certificate;
  identity: AppIdentity;
  clock: Clock;
}

interface AttestationObject {
  format: string;
  certificates: x509.X509Certificate[];
  receipt: Buffer;
  authData: Buffer;
}

export function createAttestationVerifier({
  trustedRoot,
  identity,
  clock,
}: AttestationVerifierDependencies): AttestationVerifier {
  const fail = (reason: AttestationFailure): AttestationResult => ({ ok: false, reason });

  return {
    async verify({ keyId, attestation, challenge }) {
      const decoded = decodeAttestationObject(attestation);
      if (decoded === undefined) return fail('malformed_attestation');
      if (decoded.format !== APP_ATTEST_FORMAT) return fail('unsupported_format');

      const [credentialCertificate] = decoded.certificates;
      if (credentialCertificate === undefined) return fail('malformed_attestation');
      if (!(await chainLeadsToRoot(decoded.certificates, trustedRoot, new Date(clock.now())))) {
        return fail('untrusted_certificate_chain');
      }

      const expectedNonce = sha256(decoded.authData, sha256(challenge));
      if (!attestedNonce(credentialCertificate)?.equals(expectedNonce)) return fail('nonce_mismatch');

      const publicKeySpki = Buffer.from(credentialCertificate.publicKey.rawData);
      const publicPoint = uncompressedPoint(publicKeySpki);
      if (publicPoint === undefined) return fail('unsupported_key');
      if (!sha256(publicPoint).equals(keyId)) return fail('key_id_mismatch');

      const authData = parseAttestationAuthenticatorData(decoded.authData);
      if (authData === undefined) return fail('malformed_attestation');
      if (!authData.rpIdHash.equals(identity.appIdHash)) return fail('app_identity_mismatch');
      if (authData.counter !== INITIAL_COUNTER) return fail('counter_not_zero');
      if (!authData.aaguid.equals(identity.aaguid)) return fail('environment_mismatch');
      if (!authData.credentialId.equals(keyId)) return fail('credential_id_mismatch');

      return { ok: true, publicKeySpki, receipt: decoded.receipt };
    },
  };
}

function decodeAttestationObject(bytes: Buffer): AttestationObject | undefined {
  const root = decodeCborMap(bytes);
  if (root === undefined || typeof root.fmt !== 'string' || !isRecord(root.attStmt)) return undefined;
  const authData = asBuffer(root.authData);
  const receipt = asBuffer(root.attStmt.receipt);
  const chain = root.attStmt.x5c;
  if (authData === undefined || receipt === undefined || !Array.isArray(chain)) return undefined;
  try {
    const certificates = chain.map((der) => {
      const raw = asBuffer(der);
      if (raw === undefined) throw new TypeError('certificate is not a byte string');
      return new x509.X509Certificate(new Uint8Array(raw));
    });
    return { format: root.fmt, certificates, receipt, authData };
  } catch {
    return undefined;
  }
}

async function chainLeadsToRoot(
  chain: x509.X509Certificate[],
  root: x509.X509Certificate,
  date: Date,
): Promise<boolean> {
  const certificates = [...chain, root];
  const issuers = [...chain.slice(1), root, root];
  for (const [index, certificate] of certificates.entries()) {
    const issuer = issuers[index];
    if (issuer === undefined || certificate.issuer !== issuer.subject) return false;
    if (index > 0 && !isCertificateAuthority(certificate)) return false;
    if (!(await certificate.verify({ publicKey: issuer.publicKey, date }))) return false;
  }
  return true;
}

function isCertificateAuthority(certificate: x509.X509Certificate): boolean {
  return certificate.getExtension(x509.BasicConstraintsExtension)?.ca === true;
}

function attestedNonce(certificate: x509.X509Certificate): Buffer | undefined {
  const extension = certificate.getExtension(NONCE_EXTENSION_OID);
  if (extension === null) return undefined;
  const value = Buffer.from(extension.value);
  const headerLength = NONCE_EXTENSION_HEADER.length;
  if (value.length !== headerLength + SHA256_LENGTH) return undefined;
  if (!value.subarray(0, headerLength).equals(NONCE_EXTENSION_HEADER)) return undefined;
  return value.subarray(headerLength);
}

function uncompressedPoint(publicKeySpki: Buffer): Buffer | undefined {
  try {
    const jwk = createPublicKey({ key: publicKeySpki, format: 'der', type: 'spki' }).export({ format: 'jwk' });
    if (jwk.kty !== 'EC' || jwk.crv !== ATTESTED_KEY_CURVE || jwk.x === undefined || jwk.y === undefined) {
      return undefined;
    }
    return Buffer.concat([UNCOMPRESSED_POINT_MARKER, Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  } catch {
    return undefined;
  }
}
