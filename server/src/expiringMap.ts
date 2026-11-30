import type { Clock } from './clock.js';

export type Lookup<V> = { state: 'live'; value: V } | { state: 'expired' } | { state: 'absent' };

interface Entry<V> {
  value: V;
  expiresAt: number;
}

export class ExpiringMap<V> {
  private readonly entries = new Map<string, Entry<V>>();

  constructor(
    private readonly clock: Clock,
    private readonly ttlMs: number,
  ) {}

  liveCount(): number {
    this.evictExpired();
    return this.entries.size;
  }

  insert(key: string, value: V): number {
    this.evictExpired();
    // Deleting first moves a reused key to the end, which keeps insertion order equal to expiry order.
    this.entries.delete(key);
    const expiresAt = this.clock.now() + this.ttlMs;
    this.entries.set(key, { value, expiresAt });
    return expiresAt;
  }

  lookup(key: string): Lookup<V> {
    const entry = this.entries.get(key);
    if (entry === undefined) return { state: 'absent' };
    return this.isLive(entry) ? { state: 'live', value: entry.value } : { state: 'expired' };
  }

  update(key: string, value: V): boolean {
    const entry = this.entries.get(key);
    if (entry === undefined || !this.isLive(entry)) return false;
    entry.value = value;
    return true;
  }

  delete(key: string): boolean {
    return this.entries.delete(key);
  }

  private isLive(entry: Entry<V>): boolean {
    return this.clock.now() < entry.expiresAt;
  }

  private evictExpired(): void {
    for (const [key, entry] of this.entries) {
      // The TTL is constant, so the scan can stop at the first live entry.
      if (this.isLive(entry)) return;
      this.entries.delete(key);
    }
  }
}
