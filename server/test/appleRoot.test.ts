import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { loadTrustedRoot } from '../src/appattest/appleRoot.js';

const WITHIN_VALIDITY = new Date(Date.UTC(2026, 10, 27));

describe('bundled Apple App Attestation root', () => {
  it('is the self-signed Apple root and its signature verifies', async () => {
    const root = loadTrustedRoot();
    assert.match(root.subject, /CN=Apple App Attestation Root CA/);
    assert.equal(root.issuer, root.subject);
    assert.equal(await root.verify({ publicKey: root.publicKey, date: WITHIN_VALIDITY }), true);
  });

  it('fails loudly when an override path does not exist', () => {
    assert.throws(() => loadTrustedRoot('/nonexistent/root.pem'));
  });
});
