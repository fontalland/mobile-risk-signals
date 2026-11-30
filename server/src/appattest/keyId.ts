import { SHA256_LENGTH } from '../crypto/sha256.js';

const KEY_ID_ENCODING = 'base64';

export interface KeyId {
  bytes: Buffer;
  canonical: string;
}

export function parseKeyId(value: string): KeyId | undefined {
  const bytes = Buffer.from(value, KEY_ID_ENCODING);
  return bytes.length === SHA256_LENGTH ? { bytes, canonical: bytes.toString(KEY_ID_ENCODING) } : undefined;
}
