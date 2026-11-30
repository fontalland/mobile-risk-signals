export interface AttestedKey {
  keyId: string;
  publicKeySpki: Buffer;
  receipt: Buffer;
  counter: number;
}

export type NewAttestedKey = Omit<AttestedKey, 'counter'>;

export interface AttestKeyStore {
  register(key: NewAttestedKey): boolean;
  find(keyId: string): Readonly<AttestedKey> | undefined;
  advanceCounter(keyId: string, counter: number): boolean;
}

const INITIAL_COUNTER = 0;

export class InMemoryAttestKeyStore implements AttestKeyStore {
  private readonly keys = new Map<string, AttestedKey>();

  register(key: NewAttestedKey): boolean {
    if (this.keys.has(key.keyId)) return false;
    this.keys.set(key.keyId, { ...key, counter: INITIAL_COUNTER });
    return true;
  }

  find(keyId: string): Readonly<AttestedKey> | undefined {
    return this.keys.get(keyId);
  }

  advanceCounter(keyId: string, counter: number): boolean {
    const key = this.keys.get(keyId);
    if (key === undefined || counter <= key.counter) return false;
    key.counter = counter;
    return true;
  }
}
