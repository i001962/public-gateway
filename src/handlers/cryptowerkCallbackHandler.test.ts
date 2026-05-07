import { Hono } from 'hono';

const appendEvidenceCallbackRecord = jest.fn();

jest.mock('../utils/env', () => ({
  Environment: () => ({}),
}));

jest.mock('../../plugins/cryptowerk/evidenceStore', () => {
  const actual = jest.requireActual('../../plugins/cryptowerk/evidenceStore');
  return {
    ...actual,
    appendEvidenceCallbackRecord: (...args: any[]) =>
      appendEvidenceCallbackRecord(...args),
  };
});

describe('cryptowerkCallbackHandler', () => {
  beforeEach(() => {
    appendEvidenceCallbackRecord.mockReset();
    appendEvidenceCallbackRecord.mockResolvedValue({
      backend: 'kv',
      binding: 'CRYPTOWERK_PROOFS',
    });
  });

  it('stores a batched callback payload for every retrieval id found', async () => {
    const { cryptowerkCallbackHandler } = await import(
      './cryptowerkCallbackHandler'
    );
    const app = new Hono();
    app.post('/v1/cryptowerk/callback', cryptowerkCallbackHandler);

    const response = await app.request('/v1/cryptowerk/callback', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        documents: [
          {
            retrievalId: 'ri_before_123',
            seal: { isComplete: true },
          },
          {
            retrievalId: 'ri_after_456',
            seal: { isComplete: true },
          },
        ],
      }),
    });

    expect(response.status).toBe(200);
    expect(appendEvidenceCallbackRecord).toHaveBeenCalledTimes(2);
    expect(appendEvidenceCallbackRecord.mock.calls[0][1]).toBe('ri_before_123');
    expect(appendEvidenceCallbackRecord.mock.calls[1][1]).toBe('ri_after_456');

    const payload = (await response.json()) as {
      retrievalIds: string[];
      storages: unknown[];
    };
    expect(payload.retrievalIds).toEqual(['ri_before_123', 'ri_after_456']);
    expect(payload.storages).toHaveLength(2);
  });
});
