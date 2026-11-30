import { readFileSync } from 'node:fs';
import { x509 } from './x509.js';

const BUNDLED_APPLE_ROOT = new URL('../../certs/Apple_App_Attestation_Root_CA.pem', import.meta.url);

export function loadTrustedRoot(path?: string): x509.X509Certificate {
  return new x509.X509Certificate(readFileSync(path ?? BUNDLED_APPLE_ROOT, 'utf8'));
}
