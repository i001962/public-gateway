import { HookEventType } from '../types';

export interface CryptowerkEvidenceHookRecord {
  storedAt: string;
  storageKey: string;
  eventType: HookEventType;
  traceId: string | null;
  requestType: string | null;
  provider: string | null;
  metadata: Record<string, any> | null;
  canonicalRequest: string | null;
  sha256: string | null;
  hashAlgorithm: 'SHA-256';
  lookupInfo: string | null;
  isPublic: boolean | null;
  retrievalId: string | null;
  getseal: string | null;
  response: any;
  error: any;
}

export interface CryptowerkEvidenceCallbackRecord {
  storedAt: string;
  headers: Record<string, string>;
  query: Record<string, string>;
  body: any;
  retrievalId: string | null;
}

export interface CryptowerkEvidencePacket {
  version: 1;
  retrievalId: string;
  updatedAt: string;
  traceId: string | null;
  metadata: Record<string, any> | null;
  requestType: string | null;
  provider: string | null;
  request?: CryptowerkEvidenceHookRecord;
  response?: CryptowerkEvidenceHookRecord;
  callback?: CryptowerkEvidenceCallbackRecord;
}

export interface CryptowerkEnvelopeRecord {
  version: 1;
  traceId: string;
  updatedAt: string;
  metadata: Record<string, any> | null;
  requestType: string | null;
  provider: string | null;
  requestRetrievalId: string | null;
  responseRetrievalId: string | null;
}

type RuntimeEnv = Record<string, any>;

const ENV_PROOF_KV_BINDING = 'CRYPTOWERK_PROOF_KV_BINDING';
const ENV_PROOF_R2_BINDING = 'CRYPTOWERK_PROOF_R2_BINDING';
const DEFAULT_PROOF_KV_BINDING = 'CRYPTOWERK_PROOFS';
const DEFAULT_PROOF_R2_BINDING = 'CRYPTOWERK_PROOFS_BUCKET';

export const getStorageBindingName = (
  runtimeEnv: RuntimeEnv,
  envKey: string,
  fallbackName: string
) => {
  const processEnv =
    typeof process !== 'undefined' && process?.env ? process.env : {};
  return runtimeEnv[envKey] || processEnv[envKey] || fallbackName;
};

export const getProofStorageKey = (
  retrievalId: string | null,
  sha256: string | null,
  eventType: HookEventType
) => {
  const identifier = retrievalId || sha256 || crypto.randomUUID();
  return `cryptowerk/${eventType}/${identifier}.json`;
};

export const getEvidencePacketKey = (retrievalId: string) =>
  `cryptowerk/evidence/${retrievalId}.json`;
export const getEnvelopeKey = (traceId: string) =>
  `cryptowerk/envelope/${traceId}.json`;
export const getEnvelopeLookupKey = (retrievalId: string) =>
  `cryptowerk/envelope-by-retrieval/${retrievalId}.json`;

const getKVBinding = (runtimeEnv: RuntimeEnv) => {
  const kvBindingName = getStorageBindingName(
    runtimeEnv,
    ENV_PROOF_KV_BINDING,
    DEFAULT_PROOF_KV_BINDING
  );
  const kv = runtimeEnv[kvBindingName];
  return kv?.put ? { kv, binding: kvBindingName } : null;
};

const getR2Binding = (runtimeEnv: RuntimeEnv) => {
  const r2BindingName = getStorageBindingName(
    runtimeEnv,
    ENV_PROOF_R2_BINDING,
    DEFAULT_PROOF_R2_BINDING
  );
  const r2 = runtimeEnv[r2BindingName];
  return r2?.put ? { r2, binding: r2BindingName } : null;
};

export const storeProofRecord = async (
  runtimeEnv: RuntimeEnv,
  storageKey: string,
  record: Record<string, any>
) => {
  const kvBinding = getKVBinding(runtimeEnv);
  if (kvBinding) {
    await kvBinding.kv.put(storageKey, JSON.stringify(record));
    return { backend: 'kv', binding: kvBinding.binding };
  }

  const r2Binding = getR2Binding(runtimeEnv);
  if (r2Binding) {
    await r2Binding.r2.put(storageKey, JSON.stringify(record), {
      httpMetadata: {
        contentType: 'application/json',
      },
    });
    return { backend: 'r2', binding: r2Binding.binding };
  }

  return null;
};

export const readProofRecord = async (
  runtimeEnv: RuntimeEnv,
  storageKey: string
) => {
  const kvBinding = getKVBinding(runtimeEnv);
  if (kvBinding) {
    const value = await kvBinding.kv.get(storageKey);
    return value ? JSON.parse(value) : null;
  }

  const r2Binding = getR2Binding(runtimeEnv);
  if (r2Binding) {
    const object = await r2Binding.r2.get(storageKey);
    if (!object) {
      return null;
    }
    return JSON.parse(await object.text());
  }

  return null;
};

export const mergeEvidenceHookRecord = async (
  runtimeEnv: RuntimeEnv,
  retrievalId: string,
  eventType: HookEventType,
  record: CryptowerkEvidenceHookRecord
) => {
  const storageKey = getEvidencePacketKey(retrievalId);
  const existing = ((await readProofRecord(
    runtimeEnv,
    storageKey
  )) as CryptowerkEvidencePacket | null) || {
    version: 1,
    retrievalId,
    updatedAt: new Date().toISOString(),
    traceId: record.traceId,
    metadata: record.metadata,
    requestType: record.requestType,
    provider: record.provider,
  };

  const merged: CryptowerkEvidencePacket = {
    ...existing,
    retrievalId,
    updatedAt: new Date().toISOString(),
    traceId: record.traceId || existing.traceId || null,
    metadata: record.metadata || existing.metadata || null,
    requestType: record.requestType || existing.requestType || null,
    provider: record.provider || existing.provider || null,
    ...(eventType === 'beforeRequestHook'
      ? { request: record }
      : { response: record }),
  };

  return storeProofRecord(runtimeEnv, storageKey, merged);
};

export const appendEvidenceCallbackRecord = async (
  runtimeEnv: RuntimeEnv,
  retrievalId: string,
  callbackRecord: CryptowerkEvidenceCallbackRecord
) => {
  const storageKey = getEvidencePacketKey(retrievalId);
  const existing = ((await readProofRecord(
    runtimeEnv,
    storageKey
  )) as CryptowerkEvidencePacket | null) || {
    version: 1,
    retrievalId,
    updatedAt: new Date().toISOString(),
    traceId: null,
    metadata: null,
    requestType: null,
    provider: null,
  };

  const merged: CryptowerkEvidencePacket = {
    ...existing,
    retrievalId,
    updatedAt: new Date().toISOString(),
    callback: callbackRecord,
  };

  return storeProofRecord(runtimeEnv, storageKey, merged);
};

export const upsertEnvelopeRecord = async (
  runtimeEnv: RuntimeEnv,
  traceId: string,
  eventType: HookEventType,
  record: Pick<
    CryptowerkEvidenceHookRecord,
    'metadata' | 'requestType' | 'provider'
  >,
  retrievalId: string
) => {
  const storageKey = getEnvelopeKey(traceId);
  const existing = ((await readProofRecord(
    runtimeEnv,
    storageKey
  )) as CryptowerkEnvelopeRecord | null) || {
    version: 1 as const,
    traceId,
    updatedAt: new Date().toISOString(),
    metadata: record.metadata || null,
    requestType: record.requestType || null,
    provider: record.provider || null,
    requestRetrievalId: null,
    responseRetrievalId: null,
  };

  const merged: CryptowerkEnvelopeRecord = {
    ...existing,
    traceId,
    updatedAt: new Date().toISOString(),
    metadata: record.metadata || existing.metadata || null,
    requestType: record.requestType || existing.requestType || null,
    provider: record.provider || existing.provider || null,
    ...(eventType === 'beforeRequestHook'
      ? { requestRetrievalId: retrievalId }
      : { responseRetrievalId: retrievalId }),
  };

  await storeProofRecord(runtimeEnv, storageKey, merged);
  await storeProofRecord(runtimeEnv, getEnvelopeLookupKey(retrievalId), {
    version: 1,
    traceId,
    retrievalId,
  });
  return merged;
};

export const getEnvelopeByRetrievalId = async (
  runtimeEnv: RuntimeEnv,
  retrievalId: string
) => {
  const lookup = await readProofRecord(
    runtimeEnv,
    getEnvelopeLookupKey(retrievalId)
  );
  const traceId = lookup?.traceId;
  if (!traceId || typeof traceId !== 'string') {
    return null;
  }

  return (await readProofRecord(
    runtimeEnv,
    getEnvelopeKey(traceId)
  )) as CryptowerkEnvelopeRecord | null;
};

export const findRetrievalId = (value: any): string | null => {
  if (!value) {
    return null;
  }

  if (typeof value === 'string') {
    const match = value.match(/ri[a-zA-Z0-9]+/);
    return match?.[0] || null;
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      const result = findRetrievalId(item);
      if (result) {
        return result;
      }
    }
    return null;
  }

  if (typeof value === 'object') {
    const direct =
      value.retrievalId ||
      value.retrieval_id ||
      value.registrationId ||
      value.registration_id ||
      value?.documents?.[0]?.retrievalId ||
      value?.documents?.[0]?.retrieval_id;

    if (typeof direct === 'string' && direct.length > 0) {
      return direct;
    }

    for (const nested of Object.values(value)) {
      const result = findRetrievalId(nested);
      if (result) {
        return result;
      }
    }
  }

  return null;
};

export const findRetrievalIds = (value: any): string[] => {
  const matches = new Set<string>();

  const visit = (input: any) => {
    if (!input) {
      return;
    }

    if (typeof input === 'string') {
      const found = input.match(/ri[a-zA-Z0-9]+/g) || [];
      found.forEach((match) => matches.add(match));
      return;
    }

    if (Array.isArray(input)) {
      input.forEach(visit);
      return;
    }

    if (typeof input === 'object') {
      const directValues = [
        input.retrievalId,
        input.retrieval_id,
        input.registrationId,
        input.registration_id,
      ];

      directValues.forEach((direct) => {
        if (typeof direct === 'string' && direct.length > 0) {
          matches.add(direct);
        }
      });

      Object.values(input).forEach(visit);
    }
  };

  visit(value);
  return Array.from(matches);
};
