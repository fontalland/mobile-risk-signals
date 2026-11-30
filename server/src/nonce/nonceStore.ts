import { randomBytes } from 'node:crypto';
import type { Clock } from '../clock.js';

export const NONCE_BYTES = 32;

export type ConsumeResult = 'consumed' | 'expired' | 'unknown';

export interface IssuedNonce {
  value: string;
  expiresAt: number;
}

export interface NonceStore {
  issue(): IssuedNonce | undefined;
  consume(value: string): ConsumeResult;
}

export class InMemoryNonceStore implements NonceStore {
  private readonly expiryByValue = new Map<string, number>();

  constructor(
    private readonly clock: Clock,
    private readonly ttlMs: number,
    private readonly capacity: number,
  ) {}

  issue(): IssuedNonce | undefined {
    const now = this.clock.now();
    this.evictExpired(now);
    if (this.expiryByValue.size >= this.capacity) return undefined;
    const nonce: IssuedNonce = {
      value: randomBytes(NONCE_BYTES).toString('base64url'),
      expiresAt: now + this.ttlMs,
    };
    this.expiryByValue.set(nonce.value, nonce.expiresAt);
    return nonce;
  }

  consume(value: string): ConsumeResult {
    const expiresAt = this.expiryByValue.get(value);
    if (expiresAt === undefined) return 'unknown';
    this.expiryByValue.delete(value);
    return this.clock.now() < expiresAt ? 'consumed' : 'expired';
  }

  private evictExpired(now: number): void {
    for (const [value, expiresAt] of this.expiryByValue) {
      // The TTL is constant, so insertion order is expiry order and the scan can stop at the first live entry.
      if (now < expiresAt) return;
      this.expiryByValue.delete(value);
    }
  }
}
