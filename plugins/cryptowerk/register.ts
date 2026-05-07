import {
  HookEventType,
  PluginContext,
  PluginHandler,
  PluginParameters,
} from '../types';
import { HttpError, TimeoutError, getCurrentContentPart } from '../utils';
import {
  CryptowerkEvidenceHookRecord,
  getProofStorageKey,
  mergeEvidenceHookRecord,
  storeProofRecord,
  upsertEnvelopeRecord,
} from './evidenceStore';

interface CryptowerkCredentials {
  apiKey?: string;
  apiSecret?: string;
  xApiKey?: string;
  authorization?: string;
  baseUrl: string;
  authHeader?: string;
  authScheme?: string;
}

interface CryptowerkParameters extends PluginParameters<Record<string, any>> {
  credentials?: CryptowerkCredentials;
  path?: string;
  timeout?: number;
  contentField?: string;
  textPartsField?: string;
  sha256Field?: string;
  hashAlgorithmField?: string;
  includeRequestJson?: boolean;
  extraBody?: Record<string, any>;
  blockOnError?: boolean;
  lookupInfo?: string;
  public?: boolean;
  callback?: string;
  callbackUrl?: string;
}

interface CryptowerkRuntimeEnv {
  [key: string]: any;
}

const DEFAULT_TIMEOUT = 10000;
const DEFAULT_PATH = '/register';
const ENV_BASE_URL = 'CRYPTOWERK_BASE_URL';
const ENV_API_KEY = 'CRYPTOWERK_API_KEY';
const ENV_API_SECRET = 'CRYPTOWERK_API_SECRET';
const ENV_X_API_KEY = 'CRYPTOWERK_X_API_KEY';
const ENV_AUTHORIZATION = 'CRYPTOWERK_AUTHORIZATION';
const ENV_AUTH_HEADER = 'CRYPTOWERK_AUTH_HEADER';
const ENV_AUTH_SCHEME = 'CRYPTOWERK_AUTH_SCHEME';
const ENV_HORIZON_BASE_URL = 'HORIZON_BASE_URL';
const ENV_HORIZON_API_KEY = 'HORIZON_API_KEY';
const ENV_HORIZON_API_SECRET = 'HORIZON_API_SECRET';
const ENV_HORIZON_X_API_KEY = 'HORIZON_X_API_KEY';
const ENV_HORIZON_AUTHORIZATION = 'HORIZON_AUTHORIZATION';
const ENV_CALLBACK_URL = 'CRYPTOWERK_CALLBACK_URL';
const DEFAULT_CALLBACK_URL =
  'https://rubeus.i001962.workers.dev/v1/cryptowerk/callback';

const trimSlashes = (value: string, side: 'start' | 'end') => {
  if (side === 'start') {
    return value.replace(/^\/+/, '');
  }

  return value.replace(/\/+$/, '');
};

const buildUrl = (baseUrl: string, path: string = DEFAULT_PATH) => {
  const normalizedBase = trimSlashes(baseUrl, 'end');
  const normalizedPath = trimSlashes(path || DEFAULT_PATH, 'start');
  return `${normalizedBase}/${normalizedPath}`;
};

const buildDebugUrl = (url: string, body: URLSearchParams) => {
  const query = body.toString();
  return query ? `${url}?${query}` : url;
};

const buildAuthHeader = (credentials: CryptowerkCredentials) => {
  if (credentials.apiKey && credentials.apiSecret) {
    return {
      'X-API-Key': `${credentials.apiKey} ${credentials.apiSecret}`,
    };
  }

  const xApiKey = credentials.xApiKey || '';
  const authorization = credentials.authorization || '';

  if (xApiKey || authorization) {
    const headers: Record<string, string> = {};

    if (xApiKey) {
      headers['X-API-Key'] = xApiKey;
    }

    if (authorization) {
      headers.authorization = authorization;
    }

    return headers;
  }

  const headerName = credentials.authHeader || 'Authorization';
  const scheme =
    credentials.authScheme === undefined ? 'Bearer' : credentials.authScheme;
  const headerValue = scheme
    ? `${scheme} ${credentials.apiKey}`.trim()
    : credentials.apiKey;

  return { [headerName]: headerValue };
};

const getCredentials = (
  parameters: CryptowerkParameters,
  runtimeEnv: CryptowerkRuntimeEnv = {}
): CryptowerkCredentials => {
  const parameterCredentials =
    parameters.credentials || ({} as CryptowerkCredentials);
  const processEnv =
    typeof process !== 'undefined' && process?.env ? process.env : {};
  const getEnvValue = (...keys: string[]) => {
    for (const key of keys) {
      const value = runtimeEnv[key] ?? processEnv[key];
      if (value) {
        return value;
      }
    }

    return '';
  };

  const credentials: CryptowerkCredentials = {
    baseUrl:
      parameterCredentials.baseUrl ||
      getEnvValue(ENV_BASE_URL, ENV_HORIZON_BASE_URL),
    apiKey:
      parameterCredentials.apiKey ||
      getEnvValue(ENV_API_KEY, ENV_HORIZON_API_KEY),
    apiSecret:
      parameterCredentials.apiSecret ||
      getEnvValue(ENV_API_SECRET, ENV_HORIZON_API_SECRET),
    xApiKey:
      parameterCredentials.xApiKey ||
      getEnvValue(
        ENV_X_API_KEY,
        ENV_HORIZON_X_API_KEY,
        ENV_API_KEY,
        ENV_HORIZON_API_KEY
      ),
    authorization:
      parameterCredentials.authorization ||
      getEnvValue(ENV_AUTHORIZATION, ENV_HORIZON_AUTHORIZATION) ||
      '',
    authHeader: parameterCredentials.authHeader || getEnvValue(ENV_AUTH_HEADER),
    authScheme: parameterCredentials.authScheme ?? getEnvValue(ENV_AUTH_SCHEME),
  };

  if (!credentials.baseUrl) {
    throw new Error(
      `Missing Cryptowerk base URL. Set credentials.baseUrl or ${ENV_BASE_URL}.`
    );
  }

  if (
    !(credentials.apiKey && credentials.apiSecret) &&
    !credentials.xApiKey &&
    !credentials.authorization
  ) {
    throw new Error(
      `Missing Cryptowerk credentials. Set credentials.apiKey + credentials.apiSecret, or ${ENV_API_KEY} + ${ENV_API_SECRET}, or ${ENV_X_API_KEY}.`
    );
  }

  return credentials;
};

const toHex = (buffer: ArrayBuffer) =>
  Array.from(new Uint8Array(buffer))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');

const sha256 = async (value: string) => {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return toHex(digest);
};

const getCanonicalJson = (value: any): string => JSON.stringify(value);

const getLookupInfo = (
  context: PluginContext,
  parameters: CryptowerkParameters,
  eventType: HookEventType
) => {
  if (parameters.lookupInfo) {
    return parameters.lookupInfo;
  }

  if (eventType === 'afterRequestHook') {
    return context.response?.json?.system_fingerprint || '';
  }

  return '';
};

const buildGetSealUrl = (baseUrl: string, retrievalId: string | null) => {
  if (!retrievalId) {
    return null;
  }

  return `${buildUrl(baseUrl, '/getseal')}?retrievalId=${encodeURIComponent(
    retrievalId
  )}`;
};

const registerHashes = async (
  url: string,
  headers: Record<string, string>,
  body: URLSearchParams,
  timeout: number
) => {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(url, {
      method: 'POST',
      headers,
      body,
      signal: controller.signal,
    });

    clearTimeout(id);

    if (!response.ok) {
      let errorBody = '';
      try {
        errorBody = await response.text();
      } catch (e) {
        errorBody = 'Unable to retrieve response body';
      }

      throw new HttpError(`HTTP error! status: ${response.status}`, {
        status: response.status,
        statusText: response.statusText,
        body: errorBody,
        headers: response.headers,
      });
    }

    return response.json();
  } catch (error: any) {
    clearTimeout(id);

    if (error?.name === 'AbortError') {
      throw new TimeoutError(
        `Request timed out after ${timeout}ms`,
        url,
        timeout,
        'POST'
      );
    }

    throw error;
  }
};

const getRetrievalId = (response: any) => {
  if (!response || typeof response !== 'object') {
    return null;
  }

  return (
    response.documents?.[0]?.retrievalId ||
    response.documents?.[0]?.retrieval_id ||
    response.retrievalId ||
    response.retrieval_id ||
    response.registrationId ||
    response.registration_id ||
    null
  );
};

const getErrorDetails = (error: any) => {
  if (!error?.response) {
    return null;
  }

  return {
    status: error.response.status ?? null,
    statusText: error.response.statusText ?? null,
    body: error.response.body ?? null,
  };
};

const getCallback = (
  runtimeEnv: CryptowerkRuntimeEnv,
  parameters: CryptowerkParameters
) => {
  const processEnv =
    typeof process !== 'undefined' && process?.env ? process.env : {};

  if (parameters.callback) {
    return parameters.callback;
  }

  const callbackUrl =
    parameters.callbackUrl ||
    runtimeEnv[ENV_CALLBACK_URL] ||
    processEnv[ENV_CALLBACK_URL] ||
    DEFAULT_CALLBACK_URL;

  if (!callbackUrl) {
    return '';
  }

  return `http:jsonplain:${callbackUrl};stampFormat:JSON;keepQuery:true`;
};

export const registerContent = async (
  context: PluginContext,
  parameters: CryptowerkParameters,
  eventType: HookEventType,
  runtimeEnv: CryptowerkRuntimeEnv = {}
) => {
  const credentials = getCredentials(parameters, runtimeEnv);
  const target = eventType === 'beforeRequestHook' ? 'request' : 'response';
  const json = context[target]?.json;

  if (!json) {
    return { skipped: true, payload: null, response: null };
  }

  const { content, textArray } = getCurrentContentPart(context, eventType);

  if (!content || textArray.filter(Boolean).length === 0) {
    return { skipped: true, payload: null, response: null };
  }

  const canonicalJson = getCanonicalJson(json);
  const requestSha256 = await sha256(canonicalJson);
  const lookupInfo = getLookupInfo(context, parameters, eventType);
  const isPublic = parameters.public ?? true;
  const body = new URLSearchParams({
    hashes: requestSha256,
    mode: 'individualSeal',
    publiclyRetrievable: String(isPublic),
  });

  if (lookupInfo) {
    body.set('lookupInfos', lookupInfo);
  }

  const callback = getCallback(runtimeEnv, parameters);
  if (callback) {
    body.set('callback', callback);
  }

  const url = buildUrl(credentials.baseUrl, parameters.path);
  const debugUrl = buildDebugUrl(url, body);
  const payload = {
    hookEventType: eventType,
    requestType: context.requestType || null,
    provider: context.provider || null,
    metadata: context.metadata || null,
    canonicalRequest: canonicalJson,
    sha256: requestSha256,
    hashAlgorithm: 'SHA-256' as const,
    lookupInfo: lookupInfo || null,
    isPublic,
  };
  const headers: Record<string, string> = {
    ...buildAuthHeader(credentials),
    accept: 'application/json',
    'Content-Type': 'application/x-www-form-urlencoded',
  };
  console.log('[cryptowerk.register] sending request', {
    eventType,
    url: debugUrl,
    headers: {
      ...headers,
      ...(headers['X-API-Key'] && { 'X-API-Key': '[redacted]' }),
      ...(headers.authorization && { authorization: '[redacted]' }),
    },
  });

  let response;
  try {
    response = await registerHashes(
      url,
      headers,
      body,
      parameters.timeout || DEFAULT_TIMEOUT
    );
  } catch (error: any) {
    error.cryptowerkPayload = payload;
    error.cryptowerkUrl = debugUrl;
    throw error;
  }

  const retrievalId = getRetrievalId(response);
  console.log('[cryptowerk.register] request complete', {
    eventType,
    url: debugUrl,
    requestType: context.requestType || null,
    retrievalId,
    sha256: requestSha256,
  });

  return {
    skipped: false,
    payload,
    response,
    url: debugUrl,
  };
};

export const handler: PluginHandler<CryptowerkCredentials> = async (
  context: PluginContext,
  parameters: CryptowerkParameters,
  eventType: HookEventType,
  options?: {
    env: Record<string, any>;
    getFromCacheByKey?: (key: string) => Promise<any>;
    putInCacheWithValue?: (key: string, value: any) => Promise<any>;
  }
) => {
  let error = null;
  let verdict = true;
  let data = null;
  let credentials: CryptowerkCredentials | null = null;
  let attemptedPayload: {
    hookEventType: HookEventType;
    requestType: string | null;
    provider: string | null;
    metadata: Record<string, any> | null;
    canonicalRequest: string | null;
    sha256: string | null;
    hashAlgorithm: 'SHA-256';
    lookupInfo: string | null;
    isPublic: boolean;
  } | null = null;
  const runtimeEnv = options?.env || {};

  try {
    if (eventType !== 'beforeRequestHook' && eventType !== 'afterRequestHook') {
      return { error, verdict, data };
    }

    credentials = getCredentials(parameters, runtimeEnv);
    const traceId =
      context.request?.headers?.['x-portkey-trace-id'] ||
      context.request?.headers?.['X-Portkey-Trace-Id'] ||
      null;
    const result = await registerContent(
      context,
      parameters,
      eventType,
      runtimeEnv
    );

    if (result.skipped) {
      data = {
        skipped: true,
        reason: 'No content available to register',
      };
    } else {
      attemptedPayload = result.payload;
      const retrievalId = getRetrievalId(result.response);
      const getseal = buildGetSealUrl(credentials.baseUrl, retrievalId);
      const storageKey = getProofStorageKey(
        retrievalId,
        result.payload!.sha256,
        eventType
      );
      const proofRecord: CryptowerkEvidenceHookRecord = {
        storedAt: new Date().toISOString(),
        storageKey,
        eventType,
        traceId,
        requestType: context.requestType || null,
        provider: context.provider || null,
        metadata: context.metadata || null,
        canonicalRequest: result.payload!.canonicalRequest,
        sha256: result.payload!.sha256,
        hashAlgorithm: 'SHA-256',
        lookupInfo: result.payload!.lookupInfo,
        isPublic: result.payload!.isPublic,
        retrievalId,
        getseal,
        response: result.response,
        error: null,
      };
      const storageResult = await storeProofRecord(
        runtimeEnv,
        storageKey,
        proofRecord
      );
      const evidenceResult = retrievalId
        ? await mergeEvidenceHookRecord(
            runtimeEnv,
            retrievalId,
            eventType,
            proofRecord
          )
        : null;
      if (retrievalId && traceId) {
        await upsertEnvelopeRecord(
          runtimeEnv,
          traceId,
          eventType,
          proofRecord,
          retrievalId
        );
      }
      data = {
        skipped: false,
        url: result.url,
        payload: result.payload,
        response: result.response,
        metadata: {
          hash: result.payload!.sha256,
          retrievalId,
          getseal,
        },
        storage: storageResult
          ? {
              ...storageResult,
              key: storageKey,
            }
          : null,
        evidence: evidenceResult
          ? {
              ...evidenceResult,
              key: retrievalId
                ? `cryptowerk/evidence/${retrievalId}.json`
                : null,
            }
          : null,
      };

      console.log('[cryptowerk.register] response body', result.response);
    }
  } catch (e: any) {
    delete e.stack;
    error = e;
    verdict = parameters.blockOnError ? false : true;
    attemptedPayload = attemptedPayload || e?.cryptowerkPayload || null;
    const storageKey = getProofStorageKey(
      null,
      attemptedPayload?.sha256 || null,
      eventType
    );
    const failureRecord: CryptowerkEvidenceHookRecord = {
      storedAt: new Date().toISOString(),
      storageKey,
      eventType,
      traceId:
        context.request?.headers?.['x-portkey-trace-id'] ||
        context.request?.headers?.['X-Portkey-Trace-Id'] ||
        null,
      requestType: context.requestType || null,
      provider: context.provider || null,
      metadata: context.metadata || null,
      canonicalRequest: attemptedPayload?.canonicalRequest || null,
      sha256: attemptedPayload?.sha256 || null,
      hashAlgorithm: 'SHA-256',
      lookupInfo: attemptedPayload?.lookupInfo || null,
      isPublic: attemptedPayload?.isPublic ?? parameters.public ?? true,
      retrievalId: null,
      getseal: null,
      response: null,
      error: getErrorDetails(e) || {
        name: e?.name ?? 'Error',
        message: e?.message ?? 'Unknown error',
      },
    };
    let storageResult = null;
    try {
      storageResult = await storeProofRecord(
        runtimeEnv,
        storageKey,
        failureRecord
      );
    } catch (storageError: any) {
      console.error('[cryptowerk.register] failed to persist proof record', {
        eventType,
        message: storageError?.message,
      });
    }
    data = {
      skipped: false,
      metadata: {
        hash: attemptedPayload?.sha256 || null,
        retrievalId: null,
        getseal: null,
      },
      error: getErrorDetails(e),
      storage: storageResult
        ? {
            ...storageResult,
            key: storageKey,
          }
        : null,
    };
    console.error('[cryptowerk.register] failed', {
      eventType,
      message: e?.message,
      name: e?.name,
      response: getErrorDetails(e),
    });
  }

  return { error, verdict, data };
};
