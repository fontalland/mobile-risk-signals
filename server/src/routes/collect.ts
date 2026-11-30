import { randomUUID } from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { AppIdentity } from '../appattest/appIdentity.js';
import { verifyAssertion } from '../appattest/assertion.js';
import type { AttestKeyStore } from '../appattest/attestKeyStore.js';
import { parseKeyId } from '../appattest/keyId.js';
import type { Clock } from '../clock.js';
import type { EventStore } from '../events/eventStore.js';
import { BYTES_PER_KIBIBYTE, HttpStatus } from '../http.js';
import type { IdempotencyStore } from '../idempotency/idempotencyStore.js';
import type { NonceStore } from '../nonce/nonceStore.js';
import type { PayloadValidator } from '../payload/payloadValidator.js';
import { INVALID_REQUEST_BODY, reject } from './rejection.js';

export const CollectHeader = {
  keyId: 'x-attest-key-id',
  assertion: 'x-attest-assertion',
  idempotencyKey: 'idempotency-key',
} as const;

const MAX_PAYLOAD_BYTES = 64 * BYTES_PER_KIBIBYTE;
const ASSERTION_ENCODING = 'base64';
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface CollectResult {
  eventId: string;
}

export interface CollectDependencies {
  nonceStore: NonceStore;
  attestKeyStore: AttestKeyStore;
  identity: AppIdentity;
  payloadValidator: PayloadValidator;
  idempotencyStore: IdempotencyStore<CollectResult>;
  eventStore: EventStore;
  clock: Clock;
}

export function registerCollectRoute(app: FastifyInstance, deps: CollectDependencies): void {
  const { nonceStore, attestKeyStore, identity, payloadValidator, idempotencyStore, eventStore, clock } = deps;

  app.register(async (scope) => {
    // The assertion is verified over the exact bytes received, so this route must not let the framework parse JSON.
    scope.removeAllContentTypeParsers();
    scope.addContentTypeParser('*', { parseAs: 'buffer' }, (_request, body, done) => done(null, body));

    scope.post('/v1/collect', { bodyLimit: MAX_PAYLOAD_BYTES }, async (request, reply) => {
      const keyHeader = header(request, CollectHeader.keyId);
      const assertionHeader = header(request, CollectHeader.assertion);
      const idempotencyKey = header(request, CollectHeader.idempotencyKey);
      const key = keyHeader === undefined ? undefined : parseKeyId(keyHeader);
      const body: unknown = request.body;
      if (
        key === undefined ||
        assertionHeader === undefined ||
        idempotencyKey === undefined ||
        !UUID_PATTERN.test(idempotencyKey) ||
        !Buffer.isBuffer(body)
      ) {
        return reply.code(HttpStatus.badRequest).send(INVALID_REQUEST_BODY);
      }

      const attestedKey = attestKeyStore.find(key.canonical);
      if (attestedKey === undefined) return reject(request, reply, 'unknown_key');

      const assertion = verifyAssertion({
        assertion: Buffer.from(assertionHeader, ASSERTION_ENCODING),
        clientData: body,
        publicKeySpki: attestedKey.publicKeySpki,
        identity,
      });
      if (!assertion.ok) return reject(request, reply, assertion.reason);
      if (!attestKeyStore.advanceCounter(key.canonical, assertion.counter)) {
        return reject(request, reply, 'counter_not_advanced');
      }

      const validation = payloadValidator(parseJson(body));
      if (!validation.valid) {
        return reply.code(HttpStatus.badRequest).send({ error: 'invalid_payload', details: validation.errors });
      }
      if (nonceStore.consume(validation.payload.nonce) !== 'consumed') return reject(request, reply, 'nonce_rejected');

      const scopedKey = `${key.canonical}:${idempotencyKey.toLowerCase()}`;
      const state = idempotencyStore.begin(scopedKey);
      if (state.status === 'completed') return reply.code(HttpStatus.created).send(state.result);
      if (state.status === 'in_progress') {
        return reply.code(HttpStatus.conflict).send({ error: 'request_in_progress' });
      }

      try {
        const result: CollectResult = { eventId: randomUUID() };
        eventStore.record({
          eventId: result.eventId,
          keyId: key.canonical,
          receivedAt: clock.now(),
          payload: validation.payload,
        });
        idempotencyStore.complete(scopedKey, result);
        return reply.code(HttpStatus.created).send(result);
      } catch (error) {
        idempotencyStore.abandon(scopedKey);
        throw error;
      }
    });
  });
}

function header(request: FastifyRequest, name: string): string | undefined {
  const value = request.headers[name];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function parseJson(body: Buffer): unknown {
  try {
    return JSON.parse(body.toString('utf8'));
  } catch {
    return undefined;
  }
}
