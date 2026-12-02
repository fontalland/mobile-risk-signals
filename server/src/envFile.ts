import { existsSync, readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';

export const LOCAL_ENV_FILE = new URL('../.env', import.meta.url);

export function readEnvFile(file: URL | string = LOCAL_ENV_FILE): NodeJS.ProcessEnv {
  return existsSync(file) ? parseEnv(readFileSync(file, 'utf8')) : {};
}

// Variables set in the real environment win, so a deployment never depends on a file left on disk.
export function withEnvFile(env: NodeJS.ProcessEnv, file: URL | string = LOCAL_ENV_FILE): NodeJS.ProcessEnv {
  return { ...readEnvFile(file), ...env };
}
