import Fastify, { type FastifyInstance } from 'fastify';
import { HttpStatus, MILLISECONDS_PER_SECOND } from './http.js';
import type { NonceStore } from './nonce/nonceStore.js';

export interface AppDependencies {
  nonceStore: NonceStore;
  nonceTtlMs: number;
}

export function buildApp({ nonceStore, nonceTtlMs }: AppDependencies): FastifyInstance {
  const app = Fastify();

  app.get('/healthz', async () => ({ status: 'ok' }));

  app.post('/v1/nonce', async (_request, reply) => {
    reply.header('cache-control', 'no-store');
    const nonce = nonceStore.issue();
    if (nonce === undefined) {
      return reply
        .code(HttpStatus.serviceUnavailable)
        .header('retry-after', Math.ceil(nonceTtlMs / MILLISECONDS_PER_SECOND))
        .send({ error: 'nonce_capacity_exhausted' });
    }
    return reply
      .code(HttpStatus.created)
      .send({ nonce: nonce.value, expiresAt: new Date(nonce.expiresAt).toISOString() });
  });

  return app;
}
