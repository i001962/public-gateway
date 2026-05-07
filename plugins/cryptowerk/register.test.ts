import { handler, registerContent } from './register';
import { PluginContext } from '../types';

describe('cryptowerk register handler', () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    jest.resetAllMocks();
  });

  it('registers chat content on beforeRequestHook', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        documents: [{ retrievalId: 'abc123' }],
        maxSupportedAPIVersion: 8,
        minSupportedAPIVersion: 1,
      }),
    }) as any;

    const context = {
      request: {
        json: {
          messages: [{ role: 'user', content: 'Register this prompt' }],
        },
      },
      requestType: 'chatComplete',
      provider: 'openai',
      metadata: { traceId: 'trace-1' },
    };

    const result = await handler(
      context as PluginContext,
      {
        credentials: {
          baseUrl: 'https://horizon.example.com/api',
          xApiKey: 'x-api-key-secret',
          authorization: 'Bearer auth-token',
        },
      },
      'beforeRequestHook'
    );

    expect(result.error).toBeNull();
    expect(result.verdict).toBe(true);
    expect(result.data.skipped).toBe(false);
    expect(result.data.url).toBe(
      'https://horizon.example.com/api/register?hashes=b24f41ef9f517aee70df90260ac9e28b97c6af22147e285bbd972f3acfc33d46&mode=individualSeal&publiclyRetrievable=true&callback=http%3Ajsonplain%3Ahttps%3A%2F%2Frubeus.i001962.workers.dev%2Fv1%2Fcryptowerk%2Fcallback%3BstampFormat%3AJSON%3BkeepQuery%3Atrue'
    );
    expect(result.data.metadata).toEqual({
      hash: 'b24f41ef9f517aee70df90260ac9e28b97c6af22147e285bbd972f3acfc33d46',
      retrievalId: 'abc123',
      getseal: 'https://horizon.example.com/api/getseal?retrievalId=abc123',
    });

    expect(global.fetch).toHaveBeenCalledWith(
      'https://horizon.example.com/api/register',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({
          'X-API-Key': 'x-api-key-secret',
          authorization: 'Bearer auth-token',
          accept: 'application/json',
          'Content-Type': 'application/x-www-form-urlencoded',
        }),
        body: expect.any(URLSearchParams),
        signal: expect.any(AbortSignal),
      })
    );
    const requestInit = (global.fetch as jest.Mock).mock.calls[0][1];
    expect(requestInit.body.toString()).toBe(
      'hashes=b24f41ef9f517aee70df90260ac9e28b97c6af22147e285bbd972f3acfc33d46&mode=individualSeal&publiclyRetrievable=true&callback=http%3Ajsonplain%3Ahttps%3A%2F%2Frubeus.i001962.workers.dev%2Fv1%2Fcryptowerk%2Fcallback%3BstampFormat%3AJSON%3BkeepQuery%3Atrue'
    );
    expect(result.data.payload).toBeDefined();
    expect(result.data.payload.canonicalRequest).toBe(
      '{"messages":[{"role":"user","content":"Register this prompt"}]}'
    );
    expect(result.data.payload.sha256).toBe(
      'b24f41ef9f517aee70df90260ac9e28b97c6af22147e285bbd972f3acfc33d46'
    );
    expect(result.data.payload.hashAlgorithm).toBe('SHA-256');
    expect(result.data.payload.requestType).toBe('chatComplete');
    expect(result.data.payload.provider).toBe('openai');
    expect(result.data.payload.metadata).toEqual({ traceId: 'trace-1' });
    expect(result.data.payload.lookupInfo).toBeNull();
    expect(result.data.payload.isPublic).toBe(true);
  });

  it('can register response content on afterRequestHook with a custom auth header', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ registrationId: 'resp-1' }),
    }) as any;

    const context = {
      response: {
        json: {
          system_fingerprint: 'fp_53fe5a8400',
          choices: [
            {
              message: {
                content: 'Assistant response',
              },
            },
          ],
        },
      },
      requestType: 'chatComplete',
    };

    const result = await registerContent(
      context as PluginContext,
      {
        credentials: {
          baseUrl: 'https://horizon.example.com',
          xApiKey: 'api-key',
          authorization: 'Bearer auth-token',
        },
        path: '/v1/horizon/register',
        includeRequestJson: true,
      },
      'afterRequestHook'
    );

    expect(result.skipped).toBe(false);
    expect(result.url).toBe(
      'https://horizon.example.com/v1/horizon/register?hashes=c69ad2d5b67f4832da95565cf19ff51471573cd6c1c01027390913248d8436d6&mode=individualSeal&publiclyRetrievable=true&lookupInfos=fp_53fe5a8400&callback=http%3Ajsonplain%3Ahttps%3A%2F%2Frubeus.i001962.workers.dev%2Fv1%2Fcryptowerk%2Fcallback%3BstampFormat%3AJSON%3BkeepQuery%3Atrue'
    );

    const requestInit = (global.fetch as jest.Mock).mock.calls[0][1];
    expect(requestInit.headers['X-API-Key']).toBe('api-key');
    expect(requestInit.headers.authorization).toBe('Bearer auth-token');
    expect(requestInit.headers['Content-Type']).toBe(
      'application/x-www-form-urlencoded'
    );
    expect(requestInit.body.toString()).toBe(
      'hashes=c69ad2d5b67f4832da95565cf19ff51471573cd6c1c01027390913248d8436d6&mode=individualSeal&publiclyRetrievable=true&lookupInfos=fp_53fe5a8400&callback=http%3Ajsonplain%3Ahttps%3A%2F%2Frubeus.i001962.workers.dev%2Fv1%2Fcryptowerk%2Fcallback%3BstampFormat%3AJSON%3BkeepQuery%3Atrue'
    );
    expect(result.payload).toBeDefined();
    expect(result.payload!.canonicalRequest).toBe(
      '{"system_fingerprint":"fp_53fe5a8400","choices":[{"message":{"content":"Assistant response"}}]}'
    );
    expect(result.payload!.lookupInfo).toBe('fp_53fe5a8400');
    expect(result.payload!.isPublic).toBe(true);
  });

  it('preserves a combined cryptowerk credential as the full X-API-Key header value', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        documents: [{ retrievalId: 'split-1' }],
      }),
    }) as any;

    await handler(
      {
        request: {
          json: {
            messages: [{ role: 'user', content: 'Split this credential' }],
          },
        },
        requestType: 'chatComplete',
      } as any,
      {
        credentials: {
          baseUrl: 'https://horizon.example.com',
          xApiKey: 'first-token second-token',
        },
      },
      'beforeRequestHook'
    );

    const requestInit = (global.fetch as jest.Mock).mock.calls[0][1];
    expect(requestInit.headers['X-API-Key']).toBe('first-token second-token');
    expect(requestInit.headers.authorization).toBeUndefined();
  });

  it('builds X-API-Key from separate apiKey and apiSecret credentials', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        documents: [{ retrievalId: 'pair-1' }],
      }),
    }) as any;

    await handler(
      {
        request: {
          json: {
            messages: [{ role: 'user', content: 'Pair the key and secret' }],
          },
        },
        requestType: 'chatComplete',
      } as any,
      {
        credentials: {
          baseUrl: 'https://horizon.example.com',
          apiKey: 'key-part',
          apiSecret: 'secret-part',
        },
      },
      'beforeRequestHook'
    );

    const requestInit = (global.fetch as jest.Mock).mock.calls[0][1];
    expect(requestInit.headers['X-API-Key']).toBe('key-part secret-part');
    expect(requestInit.headers.authorization).toBeUndefined();
  });

  it('matches the production cloudflare curl request shape', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        maxSupportedAPIVersion: 8,
        documents: [
          {
            retrievalId: 'ri-prod-1',
          },
        ],
        minSupportedAPIVersion: 1,
      }),
    }) as any;

    const result = await handler(
      {
        request: {
          json: {
            model: 'gpt-4o-mini',
            messages: [
              {
                role: 'user',
                content: 'Hello, how are you feeling today?',
              },
            ],
          },
        },
        requestType: 'chatComplete',
        provider: 'openai',
        metadata: {
          plugin: 'cryptowerk',
          env: 'production',
          cw_retrieval_expected: 'true',
        },
      } as any,
      {
        credentials: {
          baseUrl: 'https://developers.cryptowerk.com/platform/API/v8',
          apiKey: 'key-part',
          apiSecret: 'secret-part',
        },
        path: '/register',
        blockOnError: true,
      },
      'beforeRequestHook'
    );

    expect(result.verdict).toBe(true);
    expect(result.error).toBeNull();
    expect(result.data.url).toBe(
      'https://developers.cryptowerk.com/platform/API/v8/register?hashes=f69613fb602ae406a8635ec80d750b9df632914432b8f828c383ee26f56908e8&mode=individualSeal&publiclyRetrievable=true&callback=http%3Ajsonplain%3Ahttps%3A%2F%2Frubeus.i001962.workers.dev%2Fv1%2Fcryptowerk%2Fcallback%3BstampFormat%3AJSON%3BkeepQuery%3Atrue'
    );
    expect(result.data.payload.canonicalRequest).toBe(
      '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello, how are you feeling today?"}]}'
    );
    expect(result.data.metadata).toEqual({
      hash: 'f69613fb602ae406a8635ec80d750b9df632914432b8f828c383ee26f56908e8',
      retrievalId: 'ri-prod-1',
      getseal:
        'https://developers.cryptowerk.com/platform/API/v8/getseal?retrievalId=ri-prod-1',
    });
    expect(result.data.payload.metadata).toEqual({
      plugin: 'cryptowerk',
      env: 'production',
      cw_retrieval_expected: 'true',
    });
    const requestInit = (global.fetch as jest.Mock).mock.calls[0][1];
    expect(requestInit.body.toString()).toBe(
      'hashes=f69613fb602ae406a8635ec80d750b9df632914432b8f828c383ee26f56908e8&mode=individualSeal&publiclyRetrievable=true&callback=http%3Ajsonplain%3Ahttps%3A%2F%2Frubeus.i001962.workers.dev%2Fv1%2Fcryptowerk%2Fcallback%3BstampFormat%3AJSON%3BkeepQuery%3Atrue'
    );
  });

  it('includes the callback in beforeRequestHook registrations when the runtime env provides a callback URL', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        documents: [{ retrievalId: 'cb-before-1' }],
      }),
    }) as any;

    await handler(
      {
        request: {
          json: {
            messages: [{ role: 'user', content: 'Callback for request' }],
          },
        },
        requestType: 'chatComplete',
      } as any,
      {
        credentials: {
          baseUrl: 'https://developers.cryptowerk.com/platform/API/v8',
          apiKey: 'key-part',
          apiSecret: 'secret-part',
        },
      },
      'beforeRequestHook',
      {
        env: {
          CRYPTOWERK_CALLBACK_URL:
            'https://gateway.example.com/v1/cryptowerk/callback',
        },
      } as any
    );

    const requestInit = (global.fetch as jest.Mock).mock.calls[0][1];
    expect(requestInit.body.toString()).toContain(
      'callback=http%3Ajsonplain%3Ahttps%3A%2F%2Fgateway.example.com%2Fv1%2Fcryptowerk%2Fcallback%3BstampFormat%3AJSON%3BkeepQuery%3Atrue'
    );
  });

  it('includes the callback in afterRequestHook registrations when the runtime env provides a callback URL', async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        documents: [{ retrievalId: 'cb-after-1' }],
      }),
    }) as any;

    await handler(
      {
        response: {
          json: {
            system_fingerprint: 'fp_callback_after',
            choices: [{ message: { content: 'Callback for response' } }],
          },
        },
        requestType: 'chatComplete',
      } as any,
      {
        credentials: {
          baseUrl: 'https://developers.cryptowerk.com/platform/API/v8',
          apiKey: 'key-part',
          apiSecret: 'secret-part',
        },
      },
      'afterRequestHook',
      {
        env: {
          CRYPTOWERK_CALLBACK_URL:
            'https://gateway.example.com/v1/cryptowerk/callback',
        },
      } as any
    );

    const requestInit = (global.fetch as jest.Mock).mock.calls[0][1];
    expect(requestInit.body.toString()).toContain(
      'lookupInfos=fp_callback_after'
    );
    expect(requestInit.body.toString()).toContain(
      'callback=http%3Ajsonplain%3Ahttps%3A%2F%2Fgateway.example.com%2Fv1%2Fcryptowerk%2Fcallback%3BstampFormat%3AJSON%3BkeepQuery%3Atrue'
    );
  });

  it('skips registration when there is no content to send', async () => {
    const result = await handler(
      {
        request: {
          json: null,
        },
        requestType: 'embed',
      } as any,
      {
        credentials: {
          baseUrl: 'https://horizon.example.com',
          xApiKey: 'x-api-key-secret',
        },
      },
      'beforeRequestHook'
    );

    expect(result.error).toBeNull();
    expect(result.verdict).toBe(true);
    expect(result.data).toEqual({
      skipped: true,
      reason: 'No content available to register',
    });
  });

  it('returns verdict false when blockOnError is enabled', async () => {
    const error: any = new Error('network down');
    error.response = {
      status: 400,
      statusText: 'Bad Request',
      body: '{"message":"invalid hash"}',
    };
    global.fetch = jest.fn().mockRejectedValue(error) as any;

    const result = await handler(
      {
        request: {
          json: {
            prompt: 'Register me',
          },
        },
        requestType: 'complete',
      } as any,
      {
        credentials: {
          baseUrl: 'https://horizon.example.com',
          xApiKey: 'x-api-key-secret',
        },
        blockOnError: true,
      },
      'beforeRequestHook'
    );

    expect(result.verdict).toBe(false);
    expect(result.error).toBeInstanceOf(Error);
    expect(result.data).toEqual({
      skipped: false,
      metadata: {
        hash: '57b7ef72f0323efcd3dc603737121fe6154a06d65058206d2abf07f1df3f3a09',
        retrievalId: null,
        getseal: null,
      },
      error: {
        status: 400,
        statusText: 'Bad Request',
        body: '{"message":"invalid hash"}',
      },
      storage: null,
    });
  });
});
