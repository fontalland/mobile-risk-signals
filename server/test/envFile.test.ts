import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import { loadConfig } from '../src/config.js';
import { LOCAL_ENV_FILE, readEnvFile, withEnvFile } from '../src/envFile.js';

function envFile(contents: string): string {
  const path = join(mkdtempSync(join(tmpdir(), 'risk-signals-env-')), '.env');
  writeFileSync(path, contents);
  return path;
}

const MISSING_FILE = join(tmpdir(), 'risk-signals-env-missing', '.env');

describe('env file', () => {
  it('reads variables, skipping comments and blank lines', () => {
    const path = envFile('# local settings\nAPPLE_TEAM_ID=A1B2C3D4E5\n\nIOS_BUNDLE_ID="com.example.riskdemo"\n');
    assert.deepEqual({ ...readEnvFile(path) }, { APPLE_TEAM_ID: 'A1B2C3D4E5', IOS_BUNDLE_ID: 'com.example.riskdemo' });
  });

  it('accepts a file URL as well as a path', () => {
    const path = envFile('PORT=9001\n');
    assert.deepEqual({ ...readEnvFile(pathToFileURL(path)) }, { PORT: '9001' });
  });

  it('gives nothing when the file does not exist', () => {
    assert.deepEqual(readEnvFile(MISSING_FILE), {});
  });

  it('lets the real environment override the file', () => {
    const path = envFile('PORT=9001\nNONCE_CAPACITY=5\n');
    assert.deepEqual({ ...withEnvFile({ PORT: '7000' }, path) }, { PORT: '7000', NONCE_CAPACITY: '5' });
  });

  it('leaves the environment untouched when there is no file', () => {
    assert.deepEqual(withEnvFile({ PORT: '7000' }, MISSING_FILE), { PORT: '7000' });
  });

  it('does not change the process environment', () => {
    const path = envFile('RISK_SIGNALS_ENV_FILE_TEST=1\n');
    withEnvFile({}, path);
    assert.equal(process.env.RISK_SIGNALS_ENV_FILE_TEST, undefined);
  });

  it('feeds the configuration loader', () => {
    const path = envFile('APPLE_TEAM_ID=A1B2C3D4E5\nIOS_BUNDLE_ID=com.example.riskdemo\nPORT=9001\n');
    const config = loadConfig(withEnvFile({}, path));
    assert.equal(config.appleTeamId, 'A1B2C3D4E5');
    assert.equal(config.port, 9001);
  });

  it('treats a variable left empty in the file as unset', () => {
    const path = envFile('APPLE_TEAM_ID=\nIOS_BUNDLE_ID=com.example.riskdemo\n');
    assert.throws(() => loadConfig(withEnvFile({}, path)), /APPLE_TEAM_ID is required/);
  });

  it('looks for .env beside package.json by default', () => {
    assert.equal(LOCAL_ENV_FILE.href, new URL('../.env', import.meta.url).href);
  });
});
