import type { FastifyInstance } from 'fastify';
import type { AttestKeyStore } from '../appattest/attestKeyStore.js';
import type { AttestationVerifier } from '../appattest/attestation.js';
import { parseKeyId } from '../appattest/keyId.js';
import { BYTES_PER_KIBIBYTE, HttpStatus } from '../http.js';
import type { NonceStore } from '../nonce/nonceStore.js';
import { INVALID_REQUEST_BODY, reject } from './rejection.js';

const MAX_REQUEST_BYTES = 32 * BYTES_PER_KIBIBYTE;
const MAX_KEY_ID_LENGTH = 64;
const MAX_NONCE_LENGTH = 128;
const ATTESTATION_ENCODING = 'base64';

const bodySchema = {
  type: 'object',
  required: ['keyId', 'attestation', 'nonce'],
  properties: {
    keyId: { type: 'string', minLength: 1, maxLength: MAX_KEY_ID_LENGTH },
    attestation: { type: 'string', minLength: 1 },
    nonce: { type: 'string', minLength: 1, maxLength: MAX_NONCE_LENGTH },
  },
} as const;

interface AttestBody {
  keyId: string;
  attestation: string;
  nonce: string;
}

export interface AttestIosDependencies {
  nonceStore: NonceStore;
  attestationVerifier: AttestationVerifier;
  attestKeyStore: AttestKeyStore;
}

export function registerAttestIosRoute(
  app: FastifyInstance,
  { nonceStore, attestationVerifier, attestKeyStore }: AttestIosDependencies,
): void {
  app.post<{ Body: AttestBody }>(
    '/v1/attest/ios',
    { schema: { body: bodySchema }, bodyLimit: MAX_REQUEST_BYTES },
    async (request, reply) => {
      const { keyId, attestation, nonce } = request.body;
      const key = parseKeyId(keyId);
      if (key === undefined) return reply.code(HttpStatus.badRequest).send(INVALID_REQUEST_BODY);
      if (nonceStore.consume(nonce) !== 'consumed') return reject(request, reply, 'nonce_rejected');

      const result = await attestationVerifier.verify({
        keyId: key.bytes,
        attestation: Buffer.from(attestation, ATTESTATION_ENCODING),
        challenge: Buffer.from(nonce),
      });
      if (!result.ok) return reject(request, reply, result.reason);

      const registered = attestKeyStore.register({
        keyId: key.canonical,
        publicKeySpki: result.publicKeySpki,
        receipt: result.receipt,
      });
      if (!registered) return reject(request, reply, 'key_already_registered');

      return reply.code(HttpStatus.created).send({ keyId: key.canonical });
    },
  );
}
