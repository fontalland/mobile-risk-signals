import type { FastifyReply, FastifyRequest } from 'fastify';
import { HttpStatus } from '../http.js';

export const REJECTION_BODY = { error: 'attestation_rejected' } as const;
export const INVALID_REQUEST_BODY = { error: 'invalid_request' } as const;

// The caller gets one generic answer. The specific reason stays in the server log so an attacker cannot probe checks.
export function reject(request: FastifyRequest, reply: FastifyReply, reason: string): FastifyReply {
  request.log.warn({ reason }, 'attestation rejected');
  return reply.code(HttpStatus.unauthorized).send(REJECTION_BODY);
}
