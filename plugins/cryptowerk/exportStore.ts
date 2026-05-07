import {
  CryptowerkEvidencePacket,
  getEnvelopeByRetrievalId,
  getEvidencePacketKey,
  readProofRecord,
  storeProofRecord,
} from './evidenceStore';

type RuntimeEnv = Record<string, any>;

interface CryptowerkProofReceipt {
  source: 'getseal' | 'callback';
  retrievalId: string | null;
  verificationURL: string | null;
  hash: string | null;
  lookupInfo: string | null;
  isComplete: boolean;
  proofs: Array<{
    bundleMethod: string | null;
    blockchainGeneralName: string | null;
    instanceName: string | null;
    blockChainId: string | null;
    insertedIntoBlockchainAt: number | null;
    explorerURL: string | null;
    explorerLabel: string | null;
  }>;
}

export interface CryptowerkEvidenceExport {
  version: 1;
  status: 'unsigned';
  exportedAt: string;
  retrievalId: string;
  sourceEvidenceKey: string;
  metadata: Record<string, any> | null;
  requestType: string | null;
  provider: string | null;
  cryptowerk: {
    retrievalId: string;
    getseal: string | null;
    lookupInfo: string | null;
    callbackReceived: boolean;
    callbackStoredAt: string | null;
    seal: any;
  };
  hashes: {
    request: string | null;
    response: string | null;
  };
  content: {
    request: {
      storedAt: string;
      canonicalRequest: string | null;
      sha256: string | null;
      storageKey: string;
    } | null;
    response: {
      storedAt: string;
      canonicalRequest: string | null;
      sha256: string | null;
      storageKey: string;
    } | null;
  };
  paths: {
    inspect: string;
    export: string;
    content: string;
    proof: string;
    manifest: string;
    download: string;
  };
}

export interface CryptowerkContentExport {
  version: 1;
  retrievalId: string;
  contentType: 'application/json';
  primaryContent: 'request' | 'response' | null;
  request: {
    sha256: string | null;
    canonicalRequest: string | null;
    parsed: any;
    storedAt: string;
  } | null;
  response: {
    sha256: string | null;
    canonicalRequest: string | null;
    parsed: any;
    storedAt: string;
  } | null;
}

export interface CryptowerkProofExport {
  version: 1;
  retrievalId: string;
  callbackReceived: boolean;
  proofRollup: CryptowerkProofReceipt[];
  witness: {
    present: boolean;
    statusLabel: string;
    blockchainGeneralName: string | null;
    instanceName: string | null;
    blockChainId: string | null;
    insertedIntoBlockchainAt: number | null;
    bundleMethod: string | null;
    explorerURL: string | null;
    explorerLabel: string | null;
  };
  linkedRetrievalIds: {
    requested: string;
    request: string | null;
    response: string | null;
  };
  cryptowerk: {
    retrievalId: string;
    getseal: string | null;
    lookupInfo: string | null;
    callbackStoredAt: string | null;
    seal: any;
    verificationURL: string | null;
    isComplete: boolean;
  };
  hashes: {
    request: string | null;
    response: string | null;
  };
  sideStatus: {
    request: {
      retrievalId: string | null;
      callbackReceived: boolean;
      callbackStoredAt: string | null;
      getseal: string | null;
      lookupInfo: string | null;
      verificationURL: string | null;
      isComplete: boolean;
      seal: any;
    } | null;
    response: {
      retrievalId: string | null;
      callbackReceived: boolean;
      callbackStoredAt: string | null;
      getseal: string | null;
      lookupInfo: string | null;
      verificationURL: string | null;
      isComplete: boolean;
      seal: any;
    } | null;
  };
  callback: any;
}

export interface CryptowerkEvidenceBundle {
  version: 1;
  retrievalId: string;
  exportedAt: string;
  export: CryptowerkEvidenceExport;
  content: CryptowerkContentExport;
  proof: CryptowerkProofExport;
  manifest: DraftC2PAManifest;
}

export interface DraftC2PAManifest {
  version: 1;
  status: 'unsigned-draft';
  format: 'application/json';
  title: string;
  instance_id: string;
  claim_generator: string;
  asset_reference: {
    retrievalId: string;
    sourceEvidenceKey: string;
  };
  assertions: Array<{
    label: string;
    data: Record<string, any>;
  }>;
}

export const getEvidenceExportKey = (retrievalId: string) =>
  `evidence/export/${retrievalId}.json`;

export const getC2PAManifestKey = (retrievalId: string) =>
  `c2pa/manifest/${retrievalId}.json`;
export const getEvidenceContentKey = (retrievalId: string) =>
  `evidence/content/${retrievalId}.json`;
export const getEvidenceProofKey = (retrievalId: string) =>
  `evidence/proof/${retrievalId}.json`;
export const getEvidenceBundleKey = (retrievalId: string) =>
  `evidence/download/${retrievalId}.json`;

const getEvidenceKey = (retrievalId: string) =>
  `cryptowerk/evidence/${retrievalId}.json`;

const getCallbackDocument = (evidence: CryptowerkEvidencePacket) =>
  evidence.callback?.body?.documents?.find(
    (document: any) => document?.retrievalId === evidence.retrievalId
  ) || null;

const getSealFromEvidence = (evidence: CryptowerkEvidencePacket) =>
  getCallbackDocument(evidence)?.seal || null;

const getVerificationURLFromEvidence = (evidence: CryptowerkEvidencePacket) => {
  const callbackDocument = getCallbackDocument(evidence);
  const seal = getSealFromEvidence(evidence);
  return seal?.verificationURL || callbackDocument?.verificationURL || null;
};

const parseCanonicalJSON = (value: string | null) => {
  if (!value) {
    return null;
  }

  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
};

const getProofsFromSeal = (seal: any): any[] =>
  Array.isArray(seal?.proofs) ? seal.proofs : [];

const getExplorerDetails = (
  blockchainGeneralName: string | null,
  instanceName: string | null,
  blockChainId: string | null,
  verificationURL: string | null
) => {
  if (blockchainGeneralName === 'Ethereum' && blockChainId?.startsWith('0x')) {
    if (instanceName === '11155111') {
      return {
        explorerURL: `https://sepolia.etherscan.io/tx/${blockChainId}`,
        explorerLabel: 'View on Etherscan',
      };
    }

    return {
      explorerURL: `https://etherscan.io/tx/${blockChainId}`,
      explorerLabel: 'View on Etherscan',
    };
  }

  if (blockchainGeneralName === 'Witness' && verificationURL) {
    return {
      explorerURL: verificationURL,
      explorerLabel: 'View on Cryptowerk',
    };
  }

  return {
    explorerURL: null,
    explorerLabel: null,
  };
};

const normalizeProofs = (seal: any) =>
  getProofsFromSeal(seal).map((proof: any) => {
    const blockchainOp = (
      Array.isArray(proof?.operations) ? proof.operations : []
    ).find((operation: any) => operation?.opcode === 'BLOCKCHAIN');
    const explorer = getExplorerDetails(
      blockchainOp?.blockchainGeneralName || 'Unknown chain',
      blockchainOp?.instanceName || null,
      blockchainOp?.blockChainId || null,
      proof?.verificationURL || seal?.verificationURL || null
    );
    return {
      bundleMethod: proof?.bundleMethod || null,
      blockchainGeneralName:
        blockchainOp?.blockchainGeneralName || 'Unknown chain',
      instanceName: blockchainOp?.instanceName || null,
      blockChainId: blockchainOp?.blockChainId || null,
      insertedIntoBlockchainAt:
        typeof blockchainOp?.insertedIntoBlockchainAt === 'number'
          ? blockchainOp.insertedIntoBlockchainAt
          : null,
      explorerURL: explorer.explorerURL,
      explorerLabel: explorer.explorerLabel,
    };
  });

const normalizeProofReceipt = (
  source: 'getseal' | 'callback',
  document: any
): CryptowerkProofReceipt => ({
  source,
  retrievalId: document?.retrievalId || null,
  verificationURL:
    document?.verificationURL || document?.seal?.verificationURL || null,
  hash: document?.hash || null,
  lookupInfo: document?.lookupInfo || null,
  isComplete: !!document?.seal?.isComplete,
  proofs: normalizeProofs({
    ...document?.seal,
    verificationURL:
      document?.verificationURL || document?.seal?.verificationURL || null,
  }),
});

const getWitnessProof = (seal: any) =>
  getProofsFromSeal(seal).find((proof: any) => {
    const operations = Array.isArray(proof?.operations) ? proof.operations : [];
    return operations.some(
      (operation: any) =>
        operation?.opcode === 'BLOCKCHAIN' &&
        operation?.blockchainGeneralName === 'Witness'
    );
  }) || null;

const getWitnessOperation = (seal: any) => {
  const witnessProof = getWitnessProof(seal);
  const operations = Array.isArray(witnessProof?.operations)
    ? witnessProof.operations
    : [];

  return (
    operations.find((operation: any) => operation?.opcode === 'BLOCKCHAIN') ||
    null
  );
};

const buildWitnessStatus = (seal: any) => {
  const witnessProof = getWitnessProof(seal);
  const witnessOperation = getWitnessOperation(seal);

  return {
    present: !!witnessOperation,
    statusLabel: witnessOperation ? 'Witness recorded' : 'Waiting for witness',
    blockchainGeneralName: witnessOperation?.blockchainGeneralName || null,
    instanceName: witnessOperation?.instanceName || null,
    blockChainId: witnessOperation?.blockChainId || null,
    insertedIntoBlockchainAt:
      typeof witnessOperation?.insertedIntoBlockchainAt === 'number'
        ? witnessOperation.insertedIntoBlockchainAt
        : null,
    bundleMethod: witnessProof?.bundleMethod || null,
    explorerURL: getExplorerDetails(
      witnessOperation?.blockchainGeneralName || null,
      witnessOperation?.instanceName || null,
      witnessOperation?.blockChainId || null,
      seal?.verificationURL || null
    ).explorerURL,
    explorerLabel: getExplorerDetails(
      witnessOperation?.blockchainGeneralName || null,
      witnessOperation?.instanceName || null,
      witnessOperation?.blockChainId || null,
      seal?.verificationURL || null
    ).explorerLabel,
  };
};

const ENV_BASE_URL = 'CRYPTOWERK_BASE_URL';
const ENV_API_KEY = 'CRYPTOWERK_API_KEY';
const ENV_API_SECRET = 'CRYPTOWERK_API_SECRET';
const ENV_API_CREDENTIAL = 'CRYPTOWERK_API_CREDENTIAL';
const ENV_X_API_KEY = 'CRYPTOWERK_X_API_KEY';
const ENV_AUTHORIZATION = 'CRYPTOWERK_AUTHORIZATION';
const ENV_AUTH_HEADER = 'CRYPTOWERK_AUTH_HEADER';
const ENV_AUTH_SCHEME = 'CRYPTOWERK_AUTH_SCHEME';
const ENV_HORIZON_BASE_URL = 'HORIZON_BASE_URL';
const ENV_HORIZON_API_KEY = 'HORIZON_API_KEY';
const ENV_HORIZON_API_SECRET = 'HORIZON_API_SECRET';
const ENV_HORIZON_X_API_KEY = 'HORIZON_X_API_KEY';
const ENV_HORIZON_AUTHORIZATION = 'HORIZON_AUTHORIZATION';

interface CryptowerkFetchCredentials {
  baseUrl: string;
  apiKey: string;
  apiSecret: string;
  xApiKey: string;
  authorization: string;
  authHeader: string;
  authScheme: string;
}

const getProcessEnv = () =>
  typeof process !== 'undefined' && process?.env ? process.env : {};

const getEnvValue = (runtimeEnv: RuntimeEnv, ...keys: string[]) => {
  const processEnv = getProcessEnv();
  for (const key of keys) {
    const value = runtimeEnv[key] ?? processEnv[key];
    if (value) {
      return String(value);
    }
  }
  return '';
};

const getFetchCredentials = (
  runtimeEnv: RuntimeEnv
): CryptowerkFetchCredentials | null => {
  const credentials: CryptowerkFetchCredentials = {
    baseUrl: getEnvValue(runtimeEnv, ENV_BASE_URL, ENV_HORIZON_BASE_URL),
    apiKey: getEnvValue(runtimeEnv, ENV_API_KEY, ENV_HORIZON_API_KEY),
    apiSecret: getEnvValue(
      runtimeEnv,
      ENV_API_CREDENTIAL,
      ENV_API_SECRET,
      ENV_HORIZON_API_SECRET
    ),
    xApiKey: getEnvValue(
      runtimeEnv,
      ENV_X_API_KEY,
      ENV_HORIZON_X_API_KEY,
      ENV_API_KEY,
      ENV_HORIZON_API_KEY
    ),
    authorization: getEnvValue(
      runtimeEnv,
      ENV_AUTHORIZATION,
      ENV_HORIZON_AUTHORIZATION
    ),
    authHeader: getEnvValue(runtimeEnv, ENV_AUTH_HEADER),
    authScheme: getEnvValue(runtimeEnv, ENV_AUTH_SCHEME),
  };

  if (!credentials.baseUrl) {
    return null;
  }

  if (
    !(credentials.apiKey && credentials.apiSecret) &&
    !credentials.xApiKey &&
    !credentials.authorization
  ) {
    return null;
  }

  return credentials;
};

const buildFetchAuthHeader = (credentials: CryptowerkFetchCredentials) => {
  if (credentials.apiKey && credentials.apiSecret) {
    return {
      'X-API-Key': `${credentials.apiKey} ${credentials.apiSecret}`,
    };
  }

  if (credentials.xApiKey || credentials.authorization) {
    const headers: Record<string, string> = {};
    if (credentials.xApiKey) {
      headers['X-API-Key'] = credentials.xApiKey;
    }
    if (credentials.authorization) {
      headers.authorization = credentials.authorization;
    }
    return headers;
  }

  const headerName = credentials.authHeader || 'Authorization';
  const scheme =
    credentials.authScheme === '' ? '' : credentials.authScheme || 'Bearer';
  return {
    [headerName]: scheme
      ? `${scheme} ${credentials.apiKey}`.trim()
      : credentials.apiKey,
  };
};

const getLiveSealCandidate = (
  requestedEvidence: CryptowerkEvidencePacket,
  requestEvidence: CryptowerkEvidencePacket | null,
  responseEvidence: CryptowerkEvidencePacket | null
) => {
  const candidates = [
    requestedEvidence.response,
    requestedEvidence.request,
    responseEvidence?.response,
    requestEvidence?.request,
  ].filter(Boolean);

  return candidates.find(
    (candidate) =>
      typeof candidate?.getseal === 'string' &&
      candidate.getseal.length > 0 &&
      typeof candidate?.retrievalId === 'string' &&
      candidate.retrievalId.length > 0
  );
};

const fetchLiveSealReceipt = async (
  runtimeEnv: RuntimeEnv,
  requestedEvidence: CryptowerkEvidencePacket,
  requestEvidence: CryptowerkEvidencePacket | null,
  responseEvidence: CryptowerkEvidencePacket | null
): Promise<CryptowerkProofReceipt | null> => {
  const candidate = getLiveSealCandidate(
    requestedEvidence,
    requestEvidence,
    responseEvidence
  );
  if (!candidate?.getseal || !candidate?.retrievalId) {
    return null;
  }

  const credentials = getFetchCredentials(runtimeEnv);
  if (!credentials || typeof fetch !== 'function') {
    return null;
  }

  try {
    const response = await fetch(candidate.getseal, {
      method: 'POST',
      headers: {
        ...buildFetchAuthHeader(credentials),
        accept: 'application/json',
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        retrievalId: candidate.retrievalId,
        provideVerificationInfos: 'true',
        hashSequenceKnown: 'true',
      }).toString(),
    });
    if (!response.ok) {
      return null;
    }

    const payload: any = await response.json();
    const document =
      (Array.isArray(payload?.documents) ? payload.documents : []).find(
        (item: any) => item?.retrievalId === candidate.retrievalId
      ) || (Array.isArray(payload?.documents) ? payload.documents[0] : null);

    if (!document?.seal) {
      return null;
    }

    return normalizeProofReceipt('getseal', {
      ...document,
      retrievalId: document?.retrievalId || candidate.retrievalId,
      lookupInfo: document?.lookupInfo || candidate.lookupInfo || null,
      verificationURL:
        document?.verificationURL || document?.seal?.verificationURL || null,
    });
  } catch {
    return null;
  }
};

const getCallbackProofRollup = (callback: any): CryptowerkProofReceipt[] => {
  const documents = Array.isArray(callback?.documents)
    ? callback.documents
    : [];
  return documents.map((document: any) =>
    normalizeProofReceipt('callback', document)
  );
};

const buildPublicPaths = (retrievalId: string) => ({
  inspect: `/evidence/${retrievalId}`,
  export: `/evidence/export/${retrievalId}.json`,
  content: `/evidence/content/${retrievalId}.json`,
  proof: `/evidence/proof/${retrievalId}.json`,
  manifest: `/c2pa/manifest/${retrievalId}.json`,
  download: `/evidence/download/${retrievalId}.json`,
});

interface ResolvedEvidencePair {
  requestedRetrievalId: string;
  requestedEvidence: CryptowerkEvidencePacket;
  requestEvidence: CryptowerkEvidencePacket | null;
  responseEvidence: CryptowerkEvidencePacket | null;
}

const getRequestEvidence = (pair: ResolvedEvidencePair) =>
  pair.requestEvidence ||
  (pair.requestedEvidence.request ? pair.requestedEvidence : null);

const getResponseEvidence = (pair: ResolvedEvidencePair) =>
  pair.responseEvidence ||
  (pair.requestedEvidence.response ? pair.requestedEvidence : null);

const buildSideStatus = (evidence: CryptowerkEvidencePacket | null) => {
  if (!evidence) {
    return null;
  }

  const seal = getSealFromEvidence(evidence);
  return {
    retrievalId: evidence.retrievalId,
    callbackReceived: !!evidence.callback,
    callbackStoredAt: evidence.callback?.storedAt || null,
    getseal: evidence.response?.getseal || evidence.request?.getseal || null,
    lookupInfo:
      evidence.response?.lookupInfo || evidence.request?.lookupInfo || null,
    verificationURL: getVerificationURLFromEvidence(evidence),
    isComplete: !!seal?.isComplete,
    seal,
  };
};

export const buildEvidenceContent = (
  evidence: CryptowerkEvidencePacket | ResolvedEvidencePair
): CryptowerkContentExport => ({
  version: 1,
  retrievalId:
    'requestedRetrievalId' in evidence
      ? evidence.requestedRetrievalId
      : evidence.retrievalId,
  contentType: 'application/json',
  primaryContent: (
    'requestedRetrievalId' in evidence
      ? getResponseEvidence(evidence)
      : evidence.response
  )
    ? 'response'
    : (
          'requestedRetrievalId' in evidence
            ? getRequestEvidence(evidence)
            : evidence.request
        )
      ? 'request'
      : null,
  request: (
    'requestedRetrievalId' in evidence
      ? getRequestEvidence(evidence)?.request
      : evidence.request
  )
    ? {
        sha256: ('requestedRetrievalId' in evidence
          ? getRequestEvidence(evidence)?.request
          : evidence.request)!.sha256,
        canonicalRequest: ('requestedRetrievalId' in evidence
          ? getRequestEvidence(evidence)?.request
          : evidence.request)!.canonicalRequest,
        parsed: parseCanonicalJSON(
          ('requestedRetrievalId' in evidence
            ? getRequestEvidence(evidence)?.request
            : evidence.request)!.canonicalRequest
        ),
        storedAt: ('requestedRetrievalId' in evidence
          ? getRequestEvidence(evidence)?.request
          : evidence.request)!.storedAt,
      }
    : null,
  response: (
    'requestedRetrievalId' in evidence
      ? getResponseEvidence(evidence)?.response
      : evidence.response
  )
    ? {
        sha256: ('requestedRetrievalId' in evidence
          ? getResponseEvidence(evidence)?.response
          : evidence.response)!.sha256,
        canonicalRequest: ('requestedRetrievalId' in evidence
          ? getResponseEvidence(evidence)?.response
          : evidence.response)!.canonicalRequest,
        parsed: parseCanonicalJSON(
          ('requestedRetrievalId' in evidence
            ? getResponseEvidence(evidence)?.response
            : evidence.response)!.canonicalRequest
        ),
        storedAt: ('requestedRetrievalId' in evidence
          ? getResponseEvidence(evidence)?.response
          : evidence.response)!.storedAt,
      }
    : null,
});

export const buildEvidenceProof = (
  evidence: CryptowerkEvidencePacket | ResolvedEvidencePair,
  liveSealReceipt: CryptowerkProofReceipt | null = null
): CryptowerkProofExport => {
  const requestedEvidence =
    'requestedRetrievalId' in evidence ? evidence.requestedEvidence : evidence;
  const requestEvidence =
    'requestedRetrievalId' in evidence ? getRequestEvidence(evidence) : null;
  const responseEvidence =
    'requestedRetrievalId' in evidence ? getResponseEvidence(evidence) : null;
  const callbackDocument = getCallbackDocument(requestedEvidence);
  const seal = getSealFromEvidence(requestedEvidence);
  const verificationURL = getVerificationURLFromEvidence(requestedEvidence);
  const requestStatus = buildSideStatus(requestEvidence);
  const responseStatus = buildSideStatus(responseEvidence);
  const resolvedSeal =
    seal || responseStatus?.seal || requestStatus?.seal || null;
  const resolvedVerificationURL =
    verificationURL ||
    responseStatus?.verificationURL ||
    requestStatus?.verificationURL ||
    null;
  const proofRollup = [
    ...(liveSealReceipt ? [liveSealReceipt] : []),
    ...getCallbackProofRollup(
      requestedEvidence.callback?.body ||
        responseEvidence?.callback?.body ||
        requestEvidence?.callback?.body ||
        null
    ),
  ];
  const liveResolvedSeal =
    liveSealReceipt?.isComplete || liveSealReceipt?.proofs.length
      ? {
          ...(resolvedSeal || {}),
          isComplete: liveSealReceipt?.isComplete || !!resolvedSeal?.isComplete,
          proofs:
            liveSealReceipt?.proofs.length &&
            !getProofsFromSeal(resolvedSeal).length
              ? liveSealReceipt.proofs.map((proof) => ({
                  bundleMethod: proof.bundleMethod,
                  operations: [
                    {
                      opcode: 'BLOCKCHAIN',
                      blockchainGeneralName: proof.blockchainGeneralName,
                      instanceName: proof.instanceName,
                      blockChainId: proof.blockChainId,
                      insertedIntoBlockchainAt: proof.insertedIntoBlockchainAt,
                    },
                  ],
                }))
              : resolvedSeal?.proofs || [],
          verificationURL:
            liveSealReceipt?.verificationURL || resolvedVerificationURL || null,
        }
      : resolvedSeal;
  const effectiveSeal = liveResolvedSeal || resolvedSeal;
  const effectiveVerificationURL =
    liveSealReceipt?.verificationURL || resolvedVerificationURL || null;

  return {
    version: 1,
    retrievalId:
      'requestedRetrievalId' in evidence
        ? evidence.requestedRetrievalId
        : evidence.retrievalId,
    callbackReceived:
      !!requestedEvidence.callback ||
      !!requestStatus?.callbackReceived ||
      !!responseStatus?.callbackReceived,
    proofRollup,
    witness: buildWitnessStatus(effectiveSeal),
    linkedRetrievalIds: {
      requested:
        'requestedRetrievalId' in evidence
          ? evidence.requestedRetrievalId
          : evidence.retrievalId,
      request: requestStatus?.retrievalId || null,
      response: responseStatus?.retrievalId || null,
    },
    cryptowerk: {
      retrievalId: requestedEvidence.retrievalId,
      getseal:
        requestedEvidence.response?.getseal ||
        requestedEvidence.request?.getseal ||
        responseStatus?.getseal ||
        requestStatus?.getseal ||
        null,
      lookupInfo:
        requestedEvidence.response?.lookupInfo ||
        requestedEvidence.request?.lookupInfo ||
        responseStatus?.lookupInfo ||
        requestStatus?.lookupInfo ||
        null,
      callbackStoredAt:
        requestedEvidence.callback?.storedAt ||
        responseStatus?.callbackStoredAt ||
        requestStatus?.callbackStoredAt ||
        null,
      seal: effectiveSeal,
      verificationURL: effectiveVerificationURL,
      isComplete:
        !!effectiveSeal?.isComplete ||
        !!responseStatus?.isComplete ||
        !!requestStatus?.isComplete,
    },
    hashes: {
      request:
        requestEvidence?.request?.sha256 ||
        requestedEvidence.request?.sha256 ||
        null,
      response:
        responseEvidence?.response?.sha256 ||
        requestedEvidence.response?.sha256 ||
        null,
    },
    sideStatus: {
      request: requestStatus,
      response: responseStatus,
    },
    callback:
      requestedEvidence.callback?.body ||
      responseEvidence?.callback?.body ||
      requestEvidence?.callback?.body ||
      null,
  };
};

export const buildEvidenceExport = (
  evidence: CryptowerkEvidencePacket | ResolvedEvidencePair,
  proofExport?: CryptowerkProofExport
): CryptowerkEvidenceExport => ({
  version: 1,
  status: 'unsigned',
  exportedAt: new Date().toISOString(),
  retrievalId:
    'requestedRetrievalId' in evidence
      ? evidence.requestedRetrievalId
      : evidence.retrievalId,
  sourceEvidenceKey: getEvidenceKey(
    'requestedRetrievalId' in evidence
      ? evidence.requestedRetrievalId
      : evidence.retrievalId
  ),
  metadata:
    ('requestedRetrievalId' in evidence
      ? evidence.requestedEvidence.metadata
      : evidence.metadata) || null,
  requestType:
    ('requestedRetrievalId' in evidence
      ? evidence.requestedEvidence.requestType
      : evidence.requestType) || null,
  provider:
    ('requestedRetrievalId' in evidence
      ? evidence.requestedEvidence.provider
      : evidence.provider) || null,
  cryptowerk: {
    retrievalId:
      'requestedRetrievalId' in evidence
        ? evidence.requestedEvidence.retrievalId
        : evidence.retrievalId,
    getseal: (proofExport || buildEvidenceProof(evidence)).cryptowerk.getseal,
    lookupInfo: (proofExport || buildEvidenceProof(evidence)).cryptowerk
      .lookupInfo,
    callbackReceived: (proofExport || buildEvidenceProof(evidence))
      .callbackReceived,
    callbackStoredAt: (proofExport || buildEvidenceProof(evidence)).cryptowerk
      .callbackStoredAt,
    seal: (proofExport || buildEvidenceProof(evidence)).cryptowerk.seal,
  },
  hashes: (proofExport || buildEvidenceProof(evidence)).hashes,
  content: {
    request: (
      'requestedRetrievalId' in evidence
        ? getRequestEvidence(evidence)?.request
        : evidence.request
    )
      ? {
          storedAt: ('requestedRetrievalId' in evidence
            ? getRequestEvidence(evidence)?.request
            : evidence.request)!.storedAt,
          canonicalRequest: ('requestedRetrievalId' in evidence
            ? getRequestEvidence(evidence)?.request
            : evidence.request)!.canonicalRequest,
          sha256: ('requestedRetrievalId' in evidence
            ? getRequestEvidence(evidence)?.request
            : evidence.request)!.sha256,
          storageKey: ('requestedRetrievalId' in evidence
            ? getRequestEvidence(evidence)?.request
            : evidence.request)!.storageKey,
        }
      : null,
    response: (
      'requestedRetrievalId' in evidence
        ? getResponseEvidence(evidence)?.response
        : evidence.response
    )
      ? {
          storedAt: ('requestedRetrievalId' in evidence
            ? getResponseEvidence(evidence)?.response
            : evidence.response)!.storedAt,
          canonicalRequest: ('requestedRetrievalId' in evidence
            ? getResponseEvidence(evidence)?.response
            : evidence.response)!.canonicalRequest,
          sha256: ('requestedRetrievalId' in evidence
            ? getResponseEvidence(evidence)?.response
            : evidence.response)!.sha256,
          storageKey: ('requestedRetrievalId' in evidence
            ? getResponseEvidence(evidence)?.response
            : evidence.response)!.storageKey,
        }
      : null,
  },
  paths: buildPublicPaths(
    'requestedRetrievalId' in evidence
      ? evidence.requestedRetrievalId
      : evidence.retrievalId
  ),
});

export const buildDraftC2PAManifest = (
  evidenceExport: CryptowerkEvidenceExport
): DraftC2PAManifest => ({
  version: 1,
  status: 'unsigned-draft',
  format: 'application/json',
  title: `Cryptowerk Evidence ${evidenceExport.retrievalId}`,
  instance_id: `urn:portkey:cryptowerk:${evidenceExport.retrievalId}`,
  claim_generator: 'portkey-ai-gateway',
  asset_reference: {
    retrievalId: evidenceExport.retrievalId,
    sourceEvidenceKey: evidenceExport.sourceEvidenceKey,
  },
  assertions: [
    {
      label: 'com.portkey-ai.cryptowerk.evidence',
      data: {
        retrievalId: evidenceExport.retrievalId,
        provider: evidenceExport.provider,
        requestType: evidenceExport.requestType,
        metadata: evidenceExport.metadata,
      },
    },
    {
      label: 'com.portkey-ai.hashes',
      data: evidenceExport.hashes,
    },
    {
      label: 'com.portkey-ai.cryptowerk',
      data: evidenceExport.cryptowerk,
    },
  ],
});

export const buildEvidenceBundle = (
  evidenceExport: CryptowerkEvidenceExport,
  content: CryptowerkContentExport,
  proof: CryptowerkProofExport,
  manifest: DraftC2PAManifest
): CryptowerkEvidenceBundle => ({
  version: 1,
  retrievalId: evidenceExport.retrievalId,
  exportedAt: evidenceExport.exportedAt,
  export: evidenceExport,
  content,
  proof,
  manifest,
});

export const generateUnsignedEvidenceArtifacts = async (
  runtimeEnv: RuntimeEnv,
  retrievalId: string
) => {
  const requestedEvidence = (await readProofRecord(
    runtimeEnv,
    getEvidenceKey(retrievalId)
  )) as CryptowerkEvidencePacket | null;
  if (!requestedEvidence) {
    return null;
  }

  const envelope = await getEnvelopeByRetrievalId(runtimeEnv, retrievalId);
  const requestEvidence =
    envelope?.requestRetrievalId && envelope.requestRetrievalId !== retrievalId
      ? ((await readProofRecord(
          runtimeEnv,
          getEvidencePacketKey(envelope.requestRetrievalId)
        )) as CryptowerkEvidencePacket | null)
      : requestedEvidence.request
        ? requestedEvidence
        : null;
  const responseEvidence =
    envelope?.responseRetrievalId &&
    envelope.responseRetrievalId !== retrievalId
      ? ((await readProofRecord(
          runtimeEnv,
          getEvidencePacketKey(envelope.responseRetrievalId)
        )) as CryptowerkEvidencePacket | null)
      : requestedEvidence.response
        ? requestedEvidence
        : null;
  const evidence: ResolvedEvidencePair = {
    requestedRetrievalId: retrievalId,
    requestedEvidence,
    requestEvidence,
    responseEvidence,
  };

  const content = buildEvidenceContent(evidence);
  const liveSealReceipt = await fetchLiveSealReceipt(
    runtimeEnv,
    requestedEvidence,
    requestEvidence,
    responseEvidence
  );
  const proof = buildEvidenceProof(evidence, liveSealReceipt);
  const evidenceExport = buildEvidenceExport(evidence, proof);
  const manifest = buildDraftC2PAManifest(evidenceExport);
  const bundle = buildEvidenceBundle(evidenceExport, content, proof, manifest);

  const exportKey = getEvidenceExportKey(retrievalId);
  const contentKey = getEvidenceContentKey(retrievalId);
  const proofKey = getEvidenceProofKey(retrievalId);
  const manifestKey = getC2PAManifestKey(retrievalId);
  const bundleKey = getEvidenceBundleKey(retrievalId);

  const exportStorage = await storeProofRecord(
    runtimeEnv,
    exportKey,
    evidenceExport
  );
  const contentStorage = await storeProofRecord(
    runtimeEnv,
    contentKey,
    content
  );
  const proofStorage = await storeProofRecord(runtimeEnv, proofKey, proof);
  const manifestStorage = await storeProofRecord(
    runtimeEnv,
    manifestKey,
    manifest
  );
  const bundleStorage = await storeProofRecord(runtimeEnv, bundleKey, bundle);

  return {
    evidence,
    evidenceExport,
    content,
    proof,
    manifest,
    bundle,
    exportStorage,
    contentStorage,
    proofStorage,
    manifestStorage,
    bundleStorage,
    exportKey,
    contentKey,
    proofKey,
    manifestKey,
    bundleKey,
  };
};
