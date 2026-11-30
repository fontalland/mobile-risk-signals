import { randomBytes } from 'node:crypto';
import type { Clock } from '../clock.js';
import { ExpiringMap } from '../expiringMap.js';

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
  private readonly outstanding: ExpiringMap<true>;

  constructor(
    clock: Clock,
    ttlMs: number,
    private readonly capacity: number,
  ) {
    this.outstanding = new ExpiringMap(clock, ttlMs);
  }

  issue(): IssuedNonce | undefined {
    if (this.outstanding.liveCount() >= this.capacity) return undefined;
    const value = randomBytes(NONCE_BYTES).toString('base64url');
    return { value, expiresAt: this.outstanding.insert(value, true) };
  }

  consume(value: string): ConsumeResult {
    const found = this.outstanding.lookup(value);
    if (found.state === 'absent') return 'unknown';
    this.outstanding.delete(value);
    return found.state === 'live' ? 'consumed' : 'expired';
  }
}
