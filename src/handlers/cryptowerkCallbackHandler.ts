import { Context } from 'hono';
import {
  appendEvidenceCallbackRecord,
  findRetrievalId,
  findRetrievalIds,
  getProofStorageKey,
  upsertEnvelopeRecord,
  mergeEvidenceHookRecord,
  readProofRecord,
} from '../../plugins/cryptowerk/evidenceStore';
import { Environment } from '../utils/env';
import { HookEventType } from '../../plugins/types';

const parseBody = async (c: Context) => {
  const contentType = c.req.header('content-type') || '';

  if (contentType.includes('application/json')) {
    try {
      return await c.req.json();
    } catch {
      return null;
    }
  }

  if (contentType.includes('application/x-www-form-urlencoded')) {
    const form = await c.req.parseBody();
    return Object.fromEntries(Object.entries(form));
  }

  const text = await c.req.text();
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
};

export async function cryptowerkCallbackHandler(c: Context): Promise<Response> {
  try {
    const body = await parseBody(c);
    const url = new URL(c.req.url);
    const query = Object.fromEntries(url.searchParams.entries());
    const headers = Object.fromEntries(c.req.raw.headers.entries());
    const retrievalIds = [
      ...findRetrievalIds(body),
      ...findRetrievalIds(query),
    ].filter((id, index, allIds) => allIds.indexOf(id) === index);
    const retrievalId =
      retrievalIds[0] || findRetrievalId(body) || findRetrievalId(query);

    if (!retrievalId) {
      return new Response(
        JSON.stringify({
          status: 'failure',
          message: 'Missing retrievalId in Cryptowerk callback payload',
        }),
        {
          status: 400,
          headers: {
            'content-type': 'application/json',
          },
        }
      );
    }

    const runtimeEnv = Environment(c);
    const storedAt = new Date().toISOString();
    const documents = Array.isArray((body as any)?.documents)
      ? ((body as any).documents as any[])
      : [];

    for (const document of documents) {
      const documentRetrievalId =
        typeof document?.retrievalId === 'string' ? document.retrievalId : null;
      const documentHash =
        typeof document?.hash === 'string' ? document.hash : null;

      if (!documentRetrievalId || !documentHash) {
        continue;
      }

      for (const eventType of [
        'beforeRequestHook',
        'afterRequestHook',
      ] as HookEventType[]) {
        const storageKey = getProofStorageKey(null, documentHash, eventType);
        const orphanRecord = await readProofRecord(runtimeEnv, storageKey);

        if (!orphanRecord || orphanRecord?.retrievalId) {
          continue;
        }

        await mergeEvidenceHookRecord(
          runtimeEnv,
          documentRetrievalId,
          eventType,
          {
            ...orphanRecord,
            retrievalId: documentRetrievalId,
          }
        );
        if (orphanRecord?.traceId) {
          await upsertEnvelopeRecord(
            runtimeEnv,
            orphanRecord.traceId,
            eventType,
            orphanRecord,
            documentRetrievalId
          );
        }
      }
    }

    const storageResults = await Promise.all(
      retrievalIds.map(async (id) => ({
        retrievalId: id,
        storage: await appendEvidenceCallbackRecord(runtimeEnv, id, {
          storedAt,
          headers,
          query,
          body,
          retrievalId: id,
        }),
      }))
    );
    const storageResult = storageResults[0]?.storage || null;

    return new Response(
      JSON.stringify({
        ok: true,
        retrievalId,
        retrievalIds,
        storage: storageResult
          ? {
              ...storageResult,
              key: `cryptowerk/evidence/${retrievalId}.json`,
            }
          : null,
        storages: storageResults.map(({ retrievalId: id, storage }) => ({
          retrievalId: id,
          storage: storage
            ? {
                ...storage,
                key: `cryptowerk/evidence/${id}.json`,
              }
            : null,
        })),
      }),
      {
        status: 200,
        headers: {
          'content-type': 'application/json',
        },
      }
    );
  } catch (err: any) {
    console.error('cryptowerkCallbackHandler error:', err);
    return new Response(
      JSON.stringify({
        status: 'failure',
        message: err?.message || 'Callback handling failed',
      }),
      {
        status: 500,
        headers: {
          'content-type': 'application/json',
        },
      }
    );
  }
}
