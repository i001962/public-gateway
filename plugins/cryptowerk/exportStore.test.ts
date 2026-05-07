import { generateUnsignedEvidenceArtifacts } from './exportStore';

describe('cryptowerk exportStore envelope resolution', () => {
  const createKV = () => {
    const store = new Map<string, string>();
    return {
      put: jest.fn(async (key: string, value: string) => {
        store.set(key, value);
      }),
      get: jest.fn(async (key: string) => store.get(key) ?? null),
    };
  };

  it('builds combined before and after exports when entered from the after retrieval id', async () => {
    const kv = createKV();
    const runtimeEnv = {
      CRYPTOWERK_PROOFS: kv,
    };

    await kv.put(
      'cryptowerk/evidence/ri-before.json',
      JSON.stringify({
        version: 1,
        retrievalId: 'ri-before',
        updatedAt: '2026-04-12T16:00:00.000Z',
        traceId: 'trace-123',
        metadata: { surface: 'site-chat' },
        requestType: 'chatComplete',
        provider: 'openai',
        request: {
          storedAt: '2026-04-12T16:00:00.000Z',
          storageKey: 'cryptowerk/beforeRequestHook/ri-before.json',
          eventType: 'beforeRequestHook',
          traceId: 'trace-123',
          requestType: 'chatComplete',
          provider: 'openai',
          metadata: { surface: 'site-chat' },
          canonicalRequest: '{"messages":[{"role":"user","content":"hello"}]}',
          sha256: 'hash-before',
          hashAlgorithm: 'SHA-256',
          lookupInfo: null,
          isPublic: true,
          retrievalId: 'ri-before',
          getseal: 'https://cw.example/getseal?retrievalId=ri-before',
          response: { documents: [{ retrievalId: 'ri-before' }] },
          error: null,
        },
        callback: {
          storedAt: '2026-04-12T16:03:00.000Z',
          headers: {},
          query: {},
          retrievalId: 'ri-before',
          body: {
            documents: [
              {
                retrievalId: 'ri-before',
                verificationURL: 'https://cw.example/verify/before',
                seal: {
                  isComplete: true,
                  proof: 'before-proof',
                  proofs: [
                    {
                      bundleMethod: 'INDIVIDUAL',
                      operations: [
                        {
                          opcode: 'BLOCKCHAIN',
                          blockchainGeneralName: 'Witness',
                          instanceName: 'local',
                          blockChainId: 'ri-before',
                          insertedIntoBlockchainAt: 1776148529181,
                        },
                      ],
                    },
                  ],
                },
              },
            ],
          },
        },
      })
    );

    await kv.put(
      'cryptowerk/evidence/ri-after.json',
      JSON.stringify({
        version: 1,
        retrievalId: 'ri-after',
        updatedAt: '2026-04-12T16:01:00.000Z',
        traceId: 'trace-123',
        metadata: { surface: 'site-chat' },
        requestType: 'chatComplete',
        provider: 'openai',
        response: {
          storedAt: '2026-04-12T16:01:00.000Z',
          storageKey: 'cryptowerk/afterRequestHook/ri-after.json',
          eventType: 'afterRequestHook',
          traceId: 'trace-123',
          requestType: 'chatComplete',
          provider: 'openai',
          metadata: { surface: 'site-chat' },
          canonicalRequest:
            '{"id":"chatcmpl-1","choices":[{"message":{"content":"hi"}}]}',
          sha256: 'hash-after',
          hashAlgorithm: 'SHA-256',
          lookupInfo: 'fp_123',
          isPublic: true,
          retrievalId: 'ri-after',
          getseal: 'https://cw.example/getseal?retrievalId=ri-after',
          response: { documents: [{ retrievalId: 'ri-after' }] },
          error: null,
        },
      })
    );

    await kv.put(
      'cryptowerk/envelope/trace-123.json',
      JSON.stringify({
        version: 1,
        traceId: 'trace-123',
        updatedAt: '2026-04-12T16:01:00.000Z',
        metadata: { surface: 'site-chat' },
        requestType: 'chatComplete',
        provider: 'openai',
        requestRetrievalId: 'ri-before',
        responseRetrievalId: 'ri-after',
      })
    );

    await kv.put(
      'cryptowerk/envelope-by-retrieval/ri-after.json',
      JSON.stringify({
        version: 1,
        traceId: 'trace-123',
        retrievalId: 'ri-after',
      })
    );

    const artifacts = await generateUnsignedEvidenceArtifacts(
      runtimeEnv,
      'ri-after'
    );

    expect(artifacts).not.toBeNull();
    expect(artifacts!.content.request?.parsed).toEqual({
      messages: [{ role: 'user', content: 'hello' }],
    });
    expect(artifacts!.content.response?.parsed).toEqual({
      id: 'chatcmpl-1',
      choices: [{ message: { content: 'hi' } }],
    });
    expect(artifacts!.proof.linkedRetrievalIds).toEqual({
      requested: 'ri-after',
      request: 'ri-before',
      response: 'ri-after',
    });
    expect(artifacts!.proof.sideStatus.request).toEqual(
      expect.objectContaining({
        retrievalId: 'ri-before',
        callbackReceived: true,
        isComplete: true,
      })
    );
    expect(artifacts!.proof.sideStatus.response).toEqual(
      expect.objectContaining({
        retrievalId: 'ri-after',
        callbackReceived: false,
        isComplete: false,
      })
    );
    expect(artifacts!.proof.callbackReceived).toBe(true);
    expect(artifacts!.proof.hashes).toEqual({
      request: 'hash-before',
      response: 'hash-after',
    });
    expect(artifacts!.proof.witness).toEqual(
      expect.objectContaining({
        present: true,
        blockchainGeneralName: 'Witness',
        instanceName: 'local',
        blockChainId: 'ri-before',
        bundleMethod: 'INDIVIDUAL',
      })
    );
  });

  it('uses live getseal proof receipts before the callback arrives', async () => {
    const kv = createKV();
    const runtimeEnv = {
      CRYPTOWERK_PROOFS: kv,
      CRYPTOWERK_BASE_URL: 'https://cw.example',
      CRYPTOWERK_API_KEY: 'test-key',
      CRYPTOWERK_API_CREDENTIAL: 'test-secret',
    };

    await kv.put(
      'cryptowerk/evidence/ri-live.json',
      JSON.stringify({
        version: 1,
        retrievalId: 'ri-live',
        updatedAt: '2026-04-12T16:01:00.000Z',
        traceId: 'trace-live',
        metadata: { surface: 'site-chat' },
        requestType: 'chatComplete',
        provider: 'openai',
        response: {
          storedAt: '2026-04-12T16:01:00.000Z',
          storageKey: 'cryptowerk/afterRequestHook/ri-live.json',
          eventType: 'afterRequestHook',
          traceId: 'trace-live',
          requestType: 'chatComplete',
          provider: 'openai',
          metadata: { surface: 'site-chat' },
          canonicalRequest:
            '{"id":"chatcmpl-live","choices":[{"message":{"content":"hi"}}]}',
          sha256: 'hash-live',
          hashAlgorithm: 'SHA-256',
          lookupInfo: 'ri-live',
          isPublic: true,
          retrievalId: 'ri-live',
          getseal: 'https://cw.example/getseal?retrievalId=ri-live',
          response: { documents: [{ retrievalId: 'ri-live' }] },
          error: null,
        },
      })
    );

    const fetchMock = jest.fn(async () => ({
      ok: true,
      json: async () => ({
        documents: [
          {
            retrievalId: 'ri-live',
            verificationURL: 'https://cw.example/verify/ri-live',
            seal: {
              isComplete: true,
              proofs: [
                {
                  bundleMethod: 'INDIVIDUAL',
                  operations: [
                    {
                      opcode: 'BLOCKCHAIN',
                      blockchainGeneralName: 'Witness',
                      instanceName: 'local',
                      blockChainId: 'ri-live',
                      insertedIntoBlockchainAt: 1776148529181,
                    },
                  ],
                },
              ],
            },
          },
        ],
      }),
    }));

    const originalFetch = global.fetch;
    global.fetch = fetchMock as any;

    try {
      const artifacts = await generateUnsignedEvidenceArtifacts(
        runtimeEnv,
        'ri-live'
      );

      expect(artifacts).not.toBeNull();
      expect(artifacts!.proof.callbackReceived).toBe(false);
      expect(artifacts!.proof.cryptowerk.isComplete).toBe(true);
      expect(artifacts!.proof.witness.present).toBe(true);
      expect(artifacts!.proof.proofRollup).toEqual([
        expect.objectContaining({
          source: 'getseal',
          retrievalId: 'ri-live',
          isComplete: true,
          proofs: [
            expect.objectContaining({
              blockchainGeneralName: 'Witness',
              bundleMethod: 'INDIVIDUAL',
            }),
          ],
        }),
      ]);
      expect(artifacts!.evidenceExport.cryptowerk.seal).toEqual(
        expect.objectContaining({
          isComplete: true,
        })
      );
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      global.fetch = originalFetch;
    }
  });
});
