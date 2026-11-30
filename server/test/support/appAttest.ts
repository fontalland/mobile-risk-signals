import { type KeyObject, generateKeyPairSync, sign, webcrypto } from 'node:crypto';
import { encode } from 'cbor-x';
import { type AppIdentity, appIdentity } from '../../src/appattest/appIdentity.js';
import { x509 } from '../../src/appattest/x509.js';
import { sha256 } from '../../src/crypto/sha256.js';

export const TEST_TEAM_ID = 'A1B2C3D4E5';
export const TEST_BUNDLE_ID = 'com.example.riskdemo';
export const TEST_IDENTITY = appIdentity(TEST_TEAM_ID, TEST_BUNDLE_ID, 'production');

const DAY_MS = 86_400_000;
const CERTIFICATE_LIFETIME_DAYS = 30;
const CA_ALGORITHM = { name: 'ECDSA', namedCurve: 'P-384' } as const;
const CA_SIGNATURE = { name: 'ECDSA', hash: 'SHA-384' } as const;
const DEVICE_KEY_ALGORITHM = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const NONCE_EXTENSION_OID = '1.2.840.113635.100.8.2';
const DER = { sequence: 0x30, contextOne: 0xa1, octetString: 0x04 } as const;
const ATTESTED_CREDENTIAL_FLAG = 0x40;
const NO_FLAGS = 0x00;
const UINT32_BYTES = 4;
const UINT16_BYTES = 2;
const COORDINATE_BYTES = 32;

export interface TestAuthority {
  root: x509.X509Certificate;
  intermediate: x509.X509Certificate;
  intermediateKey: CryptoKey;
  validFrom: Date;
  validUntil: Date;
}

export interface TestAuthorityOptions {
  name?: string;
  intermediateIsCertificateAuthority?: boolean;
}

export async function createTestAuthority(now: number, options: TestAuthorityOptions = {}): Promise<TestAuthority> {
  const name = options.name ?? 'Test';
  const intermediateIsCa = options.intermediateIsCertificateAuthority ?? true;
  const validFrom = new Date(now - DAY_MS);
  const validUntil = new Date(now + CERTIFICATE_LIFETIME_DAYS * DAY_MS);
  const rootKeys = await webcrypto.subtle.generateKey(CA_ALGORITHM, true, ['sign', 'verify']);
  const intermediateKeys = await webcrypto.subtle.generateKey(CA_ALGORITHM, true, ['sign', 'verify']);
  const root = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: '01',
    name: `CN=${name} Root CA`,
    notBefore: validFrom,
    notAfter: validUntil,
    signingAlgorithm: CA_SIGNATURE,
    keys: rootKeys,
    extensions: [new x509.BasicConstraintsExtension(true, undefined, true)],
  });
  const intermediate = await x509.X509CertificateGenerator.create({
    serialNumber: '02',
    subject: `CN=${name} Attestation CA 1`,
    issuer: root.subject,
    notBefore: validFrom,
    notAfter: validUntil,
    signingAlgorithm: CA_SIGNATURE,
    publicKey: intermediateKeys.publicKey,
    signingKey: rootKeys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(intermediateIsCa, undefined, true)],
  });
  return { root, intermediate, intermediateKey: intermediateKeys.privateKey, validFrom, validUntil };
}

export interface AttestOverrides {
  identity?: AppIdentity;
  counter?: number;
  credentialId?: Buffer;
  certifiedNonce?: Buffer;
  format?: string;
  includeNonceExtension?: boolean;
}

export interface AssertOverrides {
  identity?: AppIdentity;
  counter?: number;
}

export class FakeDevice {
  readonly keyId: Buffer;
  private counter = 0;

  private constructor(
    private readonly authority: TestAuthority,
    private readonly privateKey: KeyObject,
    private readonly publicKey: KeyObject,
  ) {
    this.keyId = sha256(uncompressedPoint(publicKey));
  }

  static create(authority: TestAuthority): FakeDevice {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: DEVICE_KEY_ALGORITHM.namedCurve });
    return new FakeDevice(authority, privateKey, publicKey);
  }

  get keyIdBase64(): string {
    return this.keyId.toString('base64');
  }

  async attest(challenge: Buffer, overrides: AttestOverrides = {}): Promise<Buffer> {
    const identity = overrides.identity ?? TEST_IDENTITY;
    const credentialId = overrides.credentialId ?? this.keyId;
    const authData = Buffer.concat([
      identity.appIdHash,
      Buffer.from([ATTESTED_CREDENTIAL_FLAG]),
      uint32(overrides.counter ?? 0),
      identity.aaguid,
      uint16(credentialId.length),
      credentialId,
      coseKey(this.publicKey),
    ]);
    const nonce = overrides.certifiedNonce ?? sha256(authData, sha256(challenge));
    const credentialCertificate = await this.issueCredentialCertificate(nonce, overrides);
    return encode({
      fmt: overrides.format ?? 'apple-appattest',
      attStmt: {
        x5c: [Buffer.from(credentialCertificate.rawData), Buffer.from(this.authority.intermediate.rawData)],
        receipt: Buffer.from('synthetic-receipt'),
      },
      authData,
    });
  }

  assert(clientData: Buffer, overrides: AssertOverrides = {}): Buffer {
    const identity = overrides.identity ?? TEST_IDENTITY;
    this.counter = overrides.counter ?? this.counter + 1;
    const authenticatorData = Buffer.concat([identity.appIdHash, Buffer.from([NO_FLAGS]), uint32(this.counter)]);
    const nonce = sha256(authenticatorData, sha256(clientData));
    return encode({ signature: sign('sha256', nonce, this.privateKey), authenticatorData });
  }

  private async issueCredentialCertificate(nonce: Buffer, overrides: AttestOverrides): Promise<x509.X509Certificate> {
    const spki = this.publicKey.export({ format: 'der', type: 'spki' });
    const publicKey = await webcrypto.subtle.importKey('spki', spki, DEVICE_KEY_ALGORITHM, true, ['verify']);
    const includeNonce = overrides.includeNonceExtension ?? true;
    return x509.X509CertificateGenerator.create({
      serialNumber: '03',
      subject: `CN=${this.keyId.toString('hex')}`,
      issuer: this.authority.intermediate.subject,
      notBefore: this.authority.validFrom,
      notAfter: this.authority.validUntil,
      signingAlgorithm: CA_SIGNATURE,
      publicKey,
      signingKey: this.authority.intermediateKey,
      extensions: includeNonce ? [new x509.Extension(NONCE_EXTENSION_OID, false, new Uint8Array(nonceExtensionValue(nonce)))] : [],
    });
  }
}

function nonceExtensionValue(nonce: Buffer): Buffer {
  return der(DER.sequence, der(DER.contextOne, der(DER.octetString, nonce)));
}

function der(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag, content.length]), content]);
}

function coordinates(publicKey: KeyObject): { x: Buffer; y: Buffer } {
  const jwk = publicKey.export({ format: 'jwk' });
  return { x: Buffer.from(jwk.x ?? '', 'base64url'), y: Buffer.from(jwk.y ?? '', 'base64url') };
}

function uncompressedPoint(publicKey: KeyObject): Buffer {
  const { x, y } = coordinates(publicKey);
  return Buffer.concat([Buffer.from([0x04]), x, y]);
}

function coseKey(publicKey: KeyObject): Buffer {
  const { x, y } = coordinates(publicKey);
  const byteString = (bytes: Buffer) => Buffer.concat([Buffer.from([0x58, COORDINATE_BYTES]), bytes]);
  return Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]),
    byteString(x),
    Buffer.from([0x22]),
    byteString(y),
  ]);
}

function uint32(value: number): Buffer {
  const buffer = Buffer.alloc(UINT32_BYTES);
  buffer.writeUInt32BE(value);
  return buffer;
}

function uint16(value: number): Buffer {
  const buffer = Buffer.alloc(UINT16_BYTES);
  buffer.writeUInt16BE(value);
  return buffer;
}
