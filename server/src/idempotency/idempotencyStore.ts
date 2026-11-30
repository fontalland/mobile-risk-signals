import type { Clock } from '../clock.js';
import { ExpiringMap } from '../expiringMap.js';

export type IdempotencyState<T> =
  | { status: 'started' }
  | { status: 'in_progress' }
  | { status: 'completed'; result: T };

export interface IdempotencyStore<T> {
  begin(key: string): IdempotencyState<T>;
  complete(key: string, result: T): void;
  abandon(key: string): void;
}

type Slot<T> = { done: false } | { done: true; result: T };

export class InMemoryIdempotencyStore<T> implements IdempotencyStore<T> {
  private readonly slots: ExpiringMap<Slot<T>>;

  constructor(clock: Clock, ttlMs: number) {
    this.slots = new ExpiringMap(clock, ttlMs);
  }

  begin(key: string): IdempotencyState<T> {
    const found = this.slots.lookup(key);
    if (found.state === 'live') {
      return found.value.done ? { status: 'completed', result: found.value.result } : { status: 'in_progress' };
    }
    this.slots.insert(key, { done: false });
    return { status: 'started' };
  }

  complete(key: string, result: T): void {
    this.slots.update(key, { done: true, result });
  }

  abandon(key: string): void {
    this.slots.delete(key);
  }
}
