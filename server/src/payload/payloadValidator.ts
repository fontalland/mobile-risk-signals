import { readFileSync } from 'node:fs';
import { Ajv, type ErrorObject } from 'ajv';

const SCHEMA_V1_URL = new URL('../../../schema/payload.v1.schema.json', import.meta.url);

export interface CollectPayload {
  nonce: string;
  [field: string]: unknown;
}

export type PayloadValidation = { valid: true; payload: CollectPayload } | { valid: false; errors: string[] };

export type PayloadValidator = (payload: unknown) => PayloadValidation;

export function createPayloadValidator(): PayloadValidator {
  const ajv = new Ajv({ allErrors: true, allowUnionTypes: true });
  const validate = ajv.compile<CollectPayload>(JSON.parse(readFileSync(SCHEMA_V1_URL, 'utf8')));
  return (payload) => {
    if (validate(payload)) return { valid: true, payload };
    return { valid: false, errors: (validate.errors ?? []).map(describe) };
  };
}

function describe(error: ErrorObject): string {
  return `${error.instancePath || '/'} ${error.message ?? error.keyword}`;
}
