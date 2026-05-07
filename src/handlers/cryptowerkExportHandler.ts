import { Context } from 'hono';
import {
  DraftC2PAManifest,
  generateUnsignedEvidenceArtifacts,
  getC2PAManifestKey,
  getEvidenceBundleKey,
  getEvidenceContentKey,
  getEvidenceExportKey,
  getEvidenceProofKey,
} from '../../plugins/cryptowerk/exportStore';
import { readProofRecord } from '../../plugins/cryptowerk/evidenceStore';
import { Environment } from '../utils/env';

const jsonResponse = (body: unknown, status = 200, headers?: HeadersInit) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      ...(headers || {}),
    },
  });

const htmlResponse = (body: string, status = 200) =>
  new Response(body, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
    },
  });

const escapeHTML = (value: string) =>
  value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

const pretty = (value: unknown) => escapeHTML(JSON.stringify(value, null, 2));

const getRetrievalIdParam = (c: Context) => {
  const params = c.req.param();
  const raw =
    params.retrievalId ||
    params['retrievalId.json'] ||
    params[':retrievalId'] ||
    null;

  return raw ? raw.replace(/\.json$/, '') : null;
};

const getStoredOrGenerate = async (
  c: Context,
  key: string,
  retrievalId: string
) => {
  const runtimeEnv = Environment(c);
  const generated = await generateUnsignedEvidenceArtifacts(
    runtimeEnv,
    retrievalId
  );
  if (!generated) {
    return readProofRecord(runtimeEnv, key);
  }

  switch (key) {
    case getEvidenceExportKey(retrievalId):
      return generated.evidenceExport;
    case getEvidenceContentKey(retrievalId):
      return generated.content;
    case getEvidenceProofKey(retrievalId):
      return generated.proof;
    case getC2PAManifestKey(retrievalId):
      return generated.manifest;
    case getEvidenceBundleKey(retrievalId):
      return generated.bundle;
    default:
      return null;
  }
};

const getRequiredRetrievalId = (c: Context) => {
  const retrievalId = getRetrievalIdParam(c);
  if (!retrievalId) {
    return jsonResponse(
      {
        status: 'failure',
        message: 'Missing retrievalId in export path',
      },
      400
    );
  }

  return retrievalId;
};

const getAbsoluteURL = (c: Context, path: string) =>
  new URL(path, c.req.url).toString();

const formatDateLabel = (value: string | number | null | undefined) => {
  if (!value) {
    return 'Waiting';
  }

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return 'Waiting';
  }

  return new Intl.DateTimeFormat('en-US', {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(date);
};

const escapeForScript = (value: unknown) =>
  JSON.stringify(value).replace(/</g, '\\u003c');

const getProofRollup = (callback: any) => {
  const documents = Array.isArray(callback?.documents)
    ? callback.documents
    : [];
  return documents.map((document: any) => {
    const proofs = Array.isArray(document?.seal?.proofs)
      ? document.seal.proofs
      : [];
    return {
      retrievalId: document?.retrievalId || null,
      verificationURL: document?.verificationURL || null,
      hash: document?.hash || null,
      lookupInfo: document?.lookupInfo || null,
      proofs: proofs.map((proof: any) => {
        const blockchainOp = (
          Array.isArray(proof?.operations) ? proof.operations : []
        ).find((operation: any) => operation?.opcode === 'BLOCKCHAIN');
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
          explorerURL:
            blockchainOp?.blockchainGeneralName === 'Ethereum' &&
            blockchainOp?.blockChainId?.startsWith('0x')
              ? blockchainOp?.instanceName === '11155111'
                ? `https://sepolia.etherscan.io/tx/${blockchainOp.blockChainId}`
                : `https://etherscan.io/tx/${blockchainOp.blockChainId}`
              : blockchainOp?.blockchainGeneralName === 'Witness'
                ? document?.verificationURL ||
                  document?.seal?.verificationURL ||
                  null
                : null,
          explorerLabel:
            blockchainOp?.blockchainGeneralName === 'Ethereum' &&
            blockchainOp?.blockChainId?.startsWith('0x')
              ? 'View on Etherscan'
              : blockchainOp?.blockchainGeneralName === 'Witness'
                ? 'View on Cryptowerk'
                : null,
        };
      }),
    };
  });
};

const getNormalizedProofRollup = (proof: any) => {
  if (Array.isArray(proof?.proofRollup)) {
    return proof.proofRollup;
  }

  return getProofRollup(proof?.callback);
};

const getProofReceiptTimestamp = (document: any) =>
  Math.max(
    0,
    ...(Array.isArray(document?.proofs) ? document.proofs : []).map(
      (item: any) =>
        typeof item?.insertedIntoBlockchainAt === 'number'
          ? item.insertedIntoBlockchainAt
          : 0
    )
  );

const getPrimaryProofRollup = (proof: any) => {
  const proofRollup = getNormalizedProofRollup(proof);
  if (proofRollup.length <= 1) {
    return proofRollup;
  }

  const sorted = [...proofRollup].sort((left: any, right: any) => {
    const byProofCount =
      (Array.isArray(right?.proofs) ? right.proofs.length : 0) -
      (Array.isArray(left?.proofs) ? left.proofs.length : 0);
    if (byProofCount !== 0) {
      return byProofCount;
    }

    const byCompleteness =
      Number(!!right?.isComplete) - Number(!!left?.isComplete);
    if (byCompleteness !== 0) {
      return byCompleteness;
    }

    const byTime =
      getProofReceiptTimestamp(right) - getProofReceiptTimestamp(left);
    if (byTime !== 0) {
      return byTime;
    }

    if (left?.source === right?.source) {
      return 0;
    }

    return left?.source === 'callback' ? -1 : 1;
  });

  return [sorted[0]];
};

const formatRetrievalIdLabel = (value: string | null | undefined) => {
  if (!value) {
    return 'waiting';
  }

  if (value.length <= 18) {
    return value;
  }

  return `${value.slice(0, 10)}...${value.slice(-4)}`;
};

const renderRetrievalIdLink = (value: string | null | undefined) => {
  if (!value) {
    return '<span class="id-empty">waiting</span>';
  }

  const href = `/evidence/${encodeURIComponent(value)}`;
  return `<a class="retrieval-link" href="${escapeHTML(href)}" title="${escapeHTML(value)}">${escapeHTML(
    formatRetrievalIdLabel(value)
  )}</a>`;
};

const renderCopyValue = (
  value: string | null | undefined,
  options?: { href?: string | null; shorten?: boolean; emptyLabel?: string }
) => {
  if (!value) {
    return `<span class="id-empty">${escapeHTML(options?.emptyLabel || 'waiting')}</span>`;
  }

  const label =
    options?.shorten === false ? value : formatRetrievalIdLabel(value);
  const content = options?.href
    ? `<a class="retrieval-link" href="${escapeHTML(options.href)}" title="${escapeHTML(value)}">${escapeHTML(label)}</a>`
    : `<span class="copy-value-text" title="${escapeHTML(value)}">${escapeHTML(label)}</span>`;

  return `<span class="copy-value">${content}<button class="copy-button" type="button" data-copy="${escapeHTML(
    value
  )}" aria-label="Copy value">Copy</button></span>`;
};

const getProofStatusCopy = (proof: any, proofCount: number) => {
  const witnessReady = !!proof?.witness?.present;
  const complete = !!proof?.cryptowerk?.isComplete;

  if (proofCount > 0 && witnessReady) {
    return {
      value: complete
        ? 'Proof of existence confirmed'
        : 'Proof of existence confirmed',
      meta: complete
        ? 'Blockchain proof have landed'
        : 'CWWitness blockchain proof is in and more blockchain receipts may still arrive',
      tone: 'good',
    };
  }

  if (proofCount > 0) {
    return {
      value: 'Proof signal received',
      meta: 'Verification is starting to land',
      tone: 'good',
    };
  }

  return {
    value: 'Waiting for verification',
    meta: null,
    tone: 'pending',
  };
};

const getRollupLeadCopy = (proof: any, proofCount: number) => {
  if (proofCount > 0 && proof?.witness?.present) {
    return 'Content anchored on CW Witness blockchain. Additional sources will strengthen the verification as they arrive.';
  }

  if (proofCount > 0) {
    return 'Verification receipts are starting to arrive. The first visible proof is already useful, and later chains strengthen the record.';
  }

  return 'No proof receipts are visible yet.';
};

const renderProofRollupRows = (proofRollup: any[]) =>
  proofRollup
    .map(
      (
        document: any
      ) => `<div class="small proof-row" style="margin-top: 12px;">
        <strong style="color: var(--text); display: block; margin-bottom: 6px;">${
          document.lookupInfo
            ? escapeHTML(document.lookupInfo)
            : 'Latest proof receipt'
        }</strong>
        <div class="proof-receipt-state" style="margin-top: 8px;">
          <span class="proof-dot"></span>
          <span>${document.source === 'getseal' ? 'Live' : 'Cryptowerk receipt'}${document.isComplete || document.proofs?.length ? ' - confirmed' : ' - pending'}</span>
        </div>
        ${document.proofs
          .map(
            (item: any) => `<div style="margin-top: 6px;">
              ${escapeHTML(item.blockchainGeneralName || 'Unknown chain')}
              ${item.instanceName ? ` (${escapeHTML(item.instanceName)})` : ''}
              ${item.bundleMethod ? ` - ${escapeHTML(item.bundleMethod)}` : ''}
              ${item.insertedIntoBlockchainAt ? ` - ${escapeHTML(formatDateLabel(item.insertedIntoBlockchainAt))}` : ''}
            </div>`
          )
          .join('')}
      </div>`
    )
    .join('');

const buildInspectHTML = (
  c: Context,
  retrievalId: string,
  evidenceExport: any,
  proof: any,
  content: any,
  manifest: DraftC2PAManifest
) => {
  const links = {
    export: getAbsoluteURL(c, evidenceExport.paths.export),
    content: getAbsoluteURL(c, evidenceExport.paths.content),
    proof: getAbsoluteURL(c, evidenceExport.paths.proof),
    manifest: getAbsoluteURL(c, evidenceExport.paths.manifest),
    download: getAbsoluteURL(c, evidenceExport.paths.download),
    inspect: getAbsoluteURL(c, evidenceExport.paths.inspect),
  };

  const witness = proof.witness || {};
  const promptPayload = content.request?.parsed ||
    content.request?.canonicalRequest || { status: 'Prompt not captured yet' };
  const responsePayload = content.response?.parsed ||
    content.response?.canonicalRequest || {
      status: 'Response not captured yet',
    };
  const promptReady = !!content.request;
  const responseReady = !!content.response;
  const callbackReady = !!proof.callbackReceived;
  const witnessReady = !!witness.present;
  const proofReady = !!proof.cryptowerk?.isComplete;
  const proofRollup = getPrimaryProofRollup(proof);
  const proofCount = proofRollup.reduce(
    (count: number, document: any) => count + document.proofs.length,
    0
  );
  const finalReady = proofReady && witnessReady && proofCount > 0;
  const shouldPoll = !finalReady || !callbackReady;
  const proofStatus = getProofStatusCopy(proof, proofCount);
  const rollupLead = getRollupLeadCopy(proof, proofCount);

  const summaryCards = [
    {
      label: 'Model provider',
      value:
        `${evidenceExport.provider} - ${evidenceExport.requestType}` ||
        'unknown',
      tone: 'neutral',
    },
    {
      label: 'Prompt captured',
      value: promptReady ? 'Ready to review' : 'Waiting for prompt',
      meta: promptReady ? formatDateLabel(content.request?.storedAt) : null,
      tone: promptReady ? 'good' : 'pending',
    },
    {
      label: 'Response captured',
      value: responseReady ? 'Ready to review' : 'Waiting for response',
      meta: responseReady ? formatDateLabel(content.response?.storedAt) : null,
      tone: responseReady ? 'good' : 'pending',
    },
    {
      label: 'Proof of existence',
      value: proofCount > 0 ? 'Verified' : 'Checking',
      meta: proofCount > 0 ? 'Proof available' : null,
      tone: proofCount > 0 ? 'good' : 'pending',
    },
  ];

  const proofSummary = {
    retrievalId: proof.retrievalId,
    linkedRetrievalIds: proof.linkedRetrievalIds,
    proofRollup,
    getseal: proof.cryptowerk?.getseal,
    verificationURL: proof.cryptowerk?.verificationURL,
    callbackStoredAt: proof.cryptowerk?.callbackStoredAt,
    witness,
    hashes: proof.hashes,
    sideStatus: proof.sideStatus,
  };

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Evidence ${escapeHTML(retrievalId)}</title>
    <style>
      :root {
        color-scheme: dark;
        --bg: #09111e;
        --panel: rgba(15, 27, 51, 0.9);
        --panel-strong: #101b34;
        --panel-soft: #0b1428;
        --line: rgba(125, 168, 255, 0.16);
        --text: #edf3ff;
        --muted: #a6b6d6;
        --good: #92efb8;
        --pending: #ffd36c;
        --accent: #88d7ff;
      }
      * { box-sizing: border-box; }
      body {
        margin: 0;
        font-family: ui-sans-serif, system-ui, sans-serif;
        background:
          radial-gradient(circle at top left, rgba(62, 108, 255, 0.22), transparent 28rem),
          radial-gradient(circle at top right, rgba(54, 211, 153, 0.18), transparent 24rem),
          linear-gradient(180deg, #07101d 0%, #0a1222 45%, #08111d 100%);
        color: var(--text);
      }
      main { max-width: 1120px; margin: 0 auto; padding: 32px 20px 64px; }
      .card {
        background: var(--panel);
        border: 1px solid var(--line);
        border-radius: 24px;
        padding: 24px;
        margin-bottom: 18px;
        box-shadow: 0 24px 64px rgba(0, 0, 0, 0.18);
        backdrop-filter: blur(16px);
      }
      .hero {
        padding: 28px;
        background:
          linear-gradient(135deg, rgba(20, 36, 68, 0.98), rgba(12, 23, 43, 0.92)),
          linear-gradient(135deg, rgba(140, 227, 185, 0.08), rgba(136, 215, 255, 0.08));
      }
      h1, h2, h3, p { margin: 0; }
      h1 { font-size: clamp(2.5rem, 5vw, 4.25rem); line-height: 0.95; letter-spacing: -0.05em; }
      h2 { font-size: 1.35rem; margin-bottom: 14px; color: #d9e8ff; }
      h3 { font-size: 1rem; color: #d9e8ff; }
      p { line-height: 1.6; color: var(--muted); }
      .eyebrow {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 8px 12px;
        margin-bottom: 18px;
        border-radius: 999px;
        background: rgba(136, 215, 255, 0.12);
        color: var(--accent);
        font-size: 0.85rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.08em;
      }
      .hero-grid {
        display: grid;
        grid-template-columns: 1.4fr 0.9fr;
        gap: 18px;
        align-items: end;
      }
      .hero-copy p { max-width: 60ch; margin-top: 14px; }
      .hero-id {
        display: inline-flex;
        align-items: center;
        gap: 10px;
        flex-wrap: wrap;
        margin-top: 14px;
        padding: 10px 12px;
        border-radius: 14px;
        background: rgba(9, 20, 40, 0.7);
        border: 1px solid rgba(136, 215, 255, 0.1);
      }
      .status-banner {
        border-radius: 20px;
        padding: 18px;
        background: rgba(9, 18, 35, 0.72);
        border: 1px solid rgba(146, 239, 184, 0.12);
      }
      .status-banner strong {
        display: block;
        font-size: 1.05rem;
        margin-bottom: 6px;
      }
      .status-live {
        margin-top: 10px;
        font-size: 0.84rem;
        color: var(--muted);
      }
      .status-kicker {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        margin-bottom: 10px;
        padding: 8px 12px;
        border-radius: 999px;
        background: rgba(146, 239, 184, 0.12);
        color: var(--good);
        font-size: 0.82rem;
        font-weight: 800;
        letter-spacing: 0.03em;
        text-transform: uppercase;
      }
      .links {
        display: flex;
        flex-wrap: wrap;
        gap: 12px;
        margin-top: 22px;
      }
      .links a {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-height: 48px;
        padding: 0 18px;
        border-radius: 999px;
        text-decoration: none;
        color: #06111c;
        background: linear-gradient(135deg, #9cf0bf, #8ad8ff);
        font-weight: 800;
      }
      .summary-grid, .detail-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
        gap: 14px;
      }
      .summary-card, .detail-card {
        background: var(--panel-soft);
        border: 1px solid rgba(136, 215, 255, 0.08);
        border-radius: 18px;
        padding: 16px;
      }
      .summary-card .label {
        display: block;
        color: var(--muted);
        font-size: 0.85rem;
        margin-bottom: 8px;
        text-transform: uppercase;
        letter-spacing: 0.05em;
      }
      .summary-card .value {
        font-size: 1.1rem;
        font-weight: 700;
        color: var(--text);
      }
      .summary-card .meta {
        display: block;
        margin-top: 8px;
        color: var(--muted);
        font-size: 0.9rem;
      }
      .tone-good .value { color: var(--good); }
      .tone-pending .value { color: var(--pending); }
      details {
        border: 1px solid rgba(136, 215, 255, 0.08);
        border-radius: 18px;
        background: var(--panel-soft);
        margin-top: 14px;
        overflow: hidden;
      }
      details[open] { background: rgba(9, 20, 40, 0.95); }
      summary {
        cursor: pointer;
        list-style: none;
        padding: 16px 18px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
      }
      summary::-webkit-details-marker { display: none; }
      .summary-copy strong {
        display: block;
        margin-bottom: 4px;
        font-size: 1rem;
      }
      .summary-copy span {
        color: var(--muted);
        font-size: 0.92rem;
      }
      .pill {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        padding: 8px 12px;
        border-radius: 999px;
        font-size: 0.82rem;
        font-weight: 700;
        white-space: nowrap;
      }
      .pill.good { background: rgba(146, 239, 184, 0.14); color: var(--good); }
      .pill.pending { background: rgba(255, 211, 108, 0.14); color: var(--pending); }
      .section-body { padding: 0 18px 18px; }
      code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
      code {
        font-size: 0.95em;
        background: rgba(9, 20, 40, 0.92);
        padding: 2px 6px;
        border-radius: 8px;
      }
      pre {
        margin: 0;
        white-space: pre-wrap;
        word-break: break-word;
        background: #06101d;
        border: 1px solid rgba(136, 215, 255, 0.08);
        border-radius: 16px;
        padding: 16px;
        overflow: auto;
        color: #dbe9ff;
      }
      .note {
        margin-top: 12px;
        font-size: 0.92rem;
        color: var(--muted);
      }
      .small {
        font-size: 0.88rem;
        color: var(--muted);
        margin-top: 8px;
      }
      a.inline-link { color: var(--accent); }
      .retrieval-link {
        color: var(--accent);
        text-decoration: none;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        word-break: break-all;
      }
      .copy-value {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        flex-wrap: wrap;
        max-width: 100%;
      }
      .copy-value-text {
        color: var(--text);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        word-break: break-all;
      }
      .copy-button {
        appearance: none;
        border: 1px solid rgba(136, 215, 255, 0.16);
        background: rgba(136, 215, 255, 0.08);
        color: var(--accent);
        border-radius: 999px;
        padding: 6px 10px;
        font-size: 0.76rem;
        font-weight: 700;
        cursor: pointer;
      }
      .id-empty {
        color: var(--muted);
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      }
      .proof-receipt-state {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        color: var(--good);
        font-weight: 600;
      }
      .proof-dot {
        width: 9px;
        height: 9px;
        border-radius: 999px;
        background: var(--good);
        box-shadow: 0 0 0 6px rgba(146, 239, 184, 0.12);
      }
      .rollup-banner {
        display: inline-flex;
        align-items: center;
        gap: 10px;
        margin-top: 12px;
        padding: 10px 14px;
        border-radius: 999px;
        background: rgba(146, 239, 184, 0.12);
        color: var(--good);
        font-weight: 700;
      }
      .rollup-banner.pending {
        background: rgba(255, 211, 108, 0.12);
        color: var(--pending);
      }
      .verification-trail h3 {
        margin-bottom: 10px;
      }
      .page-footer {
        display: grid;
        grid-template-columns: 1.2fr auto;
        gap: 18px;
        align-items: center;
      }
      .footer-copy p + p {
        margin-top: 8px;
      }
      .footer-cta {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-height: 48px;
        padding: 0 18px;
        border-radius: 999px;
        text-decoration: none;
        color: #06111c;
        background: linear-gradient(135deg, #9cf0bf, #8ad8ff);
        font-weight: 800;
      }
      @media (max-width: 880px) {
        .hero-grid { grid-template-columns: 1fr; }
        .page-footer { grid-template-columns: 1fr; }
      }
      @media (max-width: 640px) {
        main { padding: 20px 14px 56px; }
        .card, .hero { padding: 18px; }
        .links { display: grid; grid-template-columns: 1fr 1fr; }
        .links a { width: 100%; min-height: 44px; padding: 0 14px; font-size: 0.95rem; }
        .summary-grid, .detail-grid { grid-template-columns: 1fr; }
        summary { align-items: flex-start; }
        .pill { margin-left: auto; }
      }
    </style>
  </head>
  <body>
    <main>
      <div class="card hero">
        <div class="hero-grid">
          <div class="hero-copy">
            <div class="eyebrow">Public Proof Record</div>
            <h1>Shareable Evidence</h1>
            <p>This evidence record is publicly viewable on this gateway. The underlying content can also be sealed with more private disclosure controls when that is required.</p>
            <div class="hero-id">
              <span class="small" style="margin-top: 0;">Record ID</span>
              ${renderCopyValue(retrievalId, {
                href: links.inspect,
              })}
            </div>
            <p>This page keeps checking for proof-of-existence on blockchains. The verification story strengthens as more proofs arrive.</p>
            <div class="links">
              <a href="${escapeHTML(links.content)}">Content JSON</a>
              <a href="${escapeHTML(links.proof)}">Proof JSON</a>
              <a href="${escapeHTML(links.manifest)}">C2PA Draft</a>
              <a href="${escapeHTML(links.download)}">Download Bundle</a>
            </div>
          </div>
          <div class="status-banner">
            <div class="status-kicker">${proofCount > 0 ? 'Verified' : 'Verifying now'}</div>
            <strong>${finalReady ? 'Evidence package is ready' : 'Some proofs are still updating'}</strong>
            <p>${
              finalReady
                ? callbackReady
                  ? 'Proof of existence is confirmed and stronger proofs are now attached.'
                  : 'Proof of existence is confirmed by CW Witness blockchain. Additional proofs are still rolling in.'
                : proofCount > 0
                  ? 'A proof has been verified. This page keeps strengthening the record as more receipts arrive.'
                  : 'This page checks for additional proofs as the evidence package fills in.'
            }</p>
            <p id="status-live" class="status-live">Live proof check active</p>
            <p class="note">Verification URL: ${
              proof.cryptowerk?.verificationURL
                ? `<a class="inline-link" href="${escapeHTML(proof.cryptowerk.verificationURL)}">open verification link</a>`
                : 'waiting for verification URL'
            }</p>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>Content Transparency</h2>
        <div class="summary-grid">
          ${summaryCards
            .map(
              (
                card,
                index
              ) => `<div class="summary-card tone-${escapeHTML(card.tone)}" data-card-index="${index}">
                <span class="label">${escapeHTML(card.label)}</span>
                <span class="value" data-card-value>${escapeHTML(card.value)}</span>
                ${card.meta ? `<span class="meta" data-card-meta>${escapeHTML(card.meta)}</span>` : '<span class="meta" data-card-meta hidden></span>'}
              </div>`
            )
            .join('')}
        </div>
        <div class="detail-grid" style="margin-top: 14px;">
          <div class="detail-card">
            <h3>Sources of truth</h3>
            <div id="proof-rollup-banner" class="rollup-banner ${proofCount > 0 ? '' : 'pending'}">${proofCount > 0 ? 'Verified' : 'Waiting for first proof receipt'}</div>
            <p id="proof-rollup-note" class="note">${escapeHTML(rollupLead)}</p>
            <div id="proof-rollup-list">${renderProofRollupRows(proofRollup)}</div>
          </div>
          <div class="detail-card verification-trail">
            <h3>Verification trail</h3>
            <p class="small">Prompt side: ${renderCopyValue(
              proof.linkedRetrievalIds?.request || null,
              {
                href: proof.linkedRetrievalIds?.request
                  ? `/evidence/${encodeURIComponent(proof.linkedRetrievalIds.request)}`
                  : null,
              }
            )}</p>
            <p class="small">Response side: ${renderCopyValue(
              proof.linkedRetrievalIds?.response || null,
              {
                href: proof.linkedRetrievalIds?.response
                  ? `/evidence/${encodeURIComponent(proof.linkedRetrievalIds.response)}`
                  : null,
              }
            )}</p>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>Evidence Details</h2>
        <details>
          <summary>
            <div class="summary-copy">
              <strong>Prompt</strong>
              <span>The request captured before the model call.</span>
            </div>
            <span class="pill ${promptReady ? 'good' : 'pending'}">${promptReady ? 'Captured' : 'Waiting'}</span>
          </summary>
          <div class="section-body">
            <pre>${pretty(promptPayload)}</pre>
          </div>
        </details>

        <details>
          <summary>
            <div class="summary-copy">
              <strong>Response</strong>
              <span>The model output captured after the model call.</span>
            </div>
            <span class="pill ${responseReady ? 'good' : 'pending'}">${responseReady ? 'Captured' : 'Waiting'}</span>
          </summary>
          <div class="section-body">
            <pre>${pretty(responsePayload)}</pre>
          </div>
        </details>

        <details>
          <summary>
            <div class="summary-copy">
              <strong>Proof metadata</strong>
              <span>Hashes, retrieval links, source of truth transactions, and independent verification details.</span>
            </div>
            <span id="proof-metadata-pill" class="pill ${finalReady ? 'good' : 'pending'}">${finalReady ? 'Ready' : 'Updating'}</span>
          </summary>
          <div class="section-body">
            <pre id="proof-metadata-json">${pretty(proofSummary)}</pre>
          </div>
        </details>

        <details>
          <summary>
            <div class="summary-copy">
              <strong>C2PA draft manifest</strong>
              <span>The generated draft manifest ready for signing and downstream packaging.</span>
            </div>
            <span class="pill good">Available</span>
          </summary>
          <div class="section-body">
            <pre>${pretty(manifest)}</pre>
          </div>
        </details>
      </div>

      <div class="card">
        <div class="page-footer">
          <div class="footer-copy">
            <h2>Need More Privacy?</h2>
            <p>Public evidence is useful for open verification, but sealed evidence can support private or selectively disclosed workflows when prompts, responses, or artifacts should not be public.</p>
            <p>Enterprise sealing patterns can keep the proof visible while limiting who can inspect the underlying content.</p>
          </div>
          <a class="footer-cta" href="https://cryptowerk.com" target="_blank" rel="noreferrer">Learn About Private Sealed Evidence</a>
        </div>
      </div>
    </main>

    <script>
      (() => {
        const proofUrl = ${escapeForScript(links.proof)};
        const verificationLink = document.querySelector('.inline-link');
        const bannerTitle = document.querySelector('.status-banner strong');
        const bannerText = document.querySelector('.status-banner p');
        const statusKicker = document.querySelector('.status-kicker');
        const statusLive = document.getElementById('status-live');
        const rollupBanner = document.getElementById('proof-rollup-banner');
        const rollupNote = document.getElementById('proof-rollup-note');
        const rollupList = document.getElementById('proof-rollup-list');
        const proofMetadataPill = document.getElementById('proof-metadata-pill');
        const proofMetadataJson = document.getElementById('proof-metadata-json');
        const summaryCards = Array.from(document.querySelectorAll('[data-card-index]'));
        const renderRetrievalIdLabel = (value) => {
          if (!value) return 'waiting';
          return value.length <= 18 ? value : value.slice(0, 10) + '...' + value.slice(-4);
        };
        const escapeHtml = (value) =>
          String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
        const renderRetrievalIdLink = (value) => {
          if (!value) return '<span class="id-empty">waiting</span>';
          const href = '/evidence/' + encodeURIComponent(value);
          return '<a class="retrieval-link" href="' + escapeHtml(href) + '" title="' + escapeHtml(value) + '">' + escapeHtml(renderRetrievalIdLabel(value)) + '</a>';
        };
        const formatDate = (value) => {
          if (!value) return 'Waiting';
          const date = new Date(value);
          if (Number.isNaN(date.getTime())) return 'Waiting';
          return new Intl.DateTimeFormat('en-US', {
            dateStyle: 'medium',
            timeStyle: 'short',
          }).format(date);
        };
        const getProofStatusCopy = (next, proofCount) => {
          const witnessReady = !!next?.witness?.present;
          const complete = !!next?.cryptowerk?.isComplete;
          if (proofCount > 0 && witnessReady) {
            return {
              value: complete ? 'Data integrity confirmed' : 'Proof of existence confirmed',
              meta: complete ? 'Blockchain proofs have landed' : 'CW Witness blockchain proof is in and additional chains may still arrive',
              tone: 'good',
            };
          }
          if (proofCount > 0) {
            return {
              value: 'Proof signal received',
              meta: 'Verification is starting to land',
              tone: 'good',
            };
          }
          return {
            value: 'Waiting for verification',
            meta: null,
            tone: 'pending',
          };
        };
        const getRollupLeadCopy = (next, proofCount) => {
          if (proofCount > 0 && next?.witness?.present) {
            return 'Content has a CW Witness blockchain proof of existence. Additional blockchain transactions strengthen the verification.';
          }
          if (proofCount > 0) {
            return 'Verification receipts are starting to arrive. The first proof is in and more blockchains will strengthen the record.';
          }
          return 'No proof receipts are visible yet.';
        };
        const getProofReceiptTimestamp = (document) =>
          Math.max(
            0,
            ...(Array.isArray(document?.proofs) ? document.proofs : []).map((item) =>
              typeof item?.insertedIntoBlockchainAt === 'number' ? item.insertedIntoBlockchainAt : 0
            )
          );
        const getPrimaryProofRollup = (next) => {
          const proofRollup = Array.isArray(next?.proofRollup) ? next.proofRollup : [];
          if (proofRollup.length <= 1) return proofRollup;
          const sorted = [...proofRollup].sort((left, right) => {
            const byProofCount =
              (Array.isArray(right?.proofs) ? right.proofs.length : 0) -
              (Array.isArray(left?.proofs) ? left.proofs.length : 0);
            if (byProofCount !== 0) return byProofCount;
            const byCompleteness = Number(!!right?.isComplete) - Number(!!left?.isComplete);
            if (byCompleteness !== 0) return byCompleteness;
            const byTime = getProofReceiptTimestamp(right) - getProofReceiptTimestamp(left);
            if (byTime !== 0) return byTime;
            if (left?.source === right?.source) return 0;
            return left?.source === 'callback' ? -1 : 1;
          });
          return [sorted[0]];
        };
        const renderProofRollupRows = (proofRollup) =>
          proofRollup
            .map(
              (document) => '<div class="small proof-row" style="margin-top: 12px;">'
                + '<strong style="color: var(--text); display: block; margin-bottom: 6px;">'
                + (document.lookupInfo
                  ? escapeHtml(document.lookupInfo)
                  : 'Latest proof receipt')
                + '</strong>'
                + '<div class="proof-receipt-state" style="margin-top: 8px;">'
                + '<span class="proof-dot"></span>'
                + '<span>'
                + (document.source === 'getseal' ? 'Proof receipt' : 'Proof receipt')
                + ((document.isComplete || (Array.isArray(document.proofs) && document.proofs.length)) ? ' - confirmed' : ' - pending')
                + '</span>'
                + '</div>'
                + (Array.isArray(document.proofs) ? document.proofs : [])
                  .map(
                    (item) => '<div style="margin-top: 6px;">'
                      + escapeHtml(item.blockchainGeneralName || 'Unknown chain')
                      + (item.instanceName ? ' (' + escapeHtml(item.instanceName) + ')' : '')
                      + (item.bundleMethod ? ' - ' + escapeHtml(item.bundleMethod) : '')
                      + (item.insertedIntoBlockchainAt ? ' - ' + escapeHtml(formatDate(item.insertedIntoBlockchainAt)) : '')
                      + (item.explorerURL ? ' - <a class="inline-link" href="' + escapeHtml(item.explorerURL) + '" target="_blank" rel="noreferrer">' + escapeHtml(item.explorerLabel || 'View source') + '</a>' : '')
                      + '</div>'
                  )
                  .join('')
                + '</div>'
            )
            .join('');
        const buildProofSummary = (next, proofRollup) => ({
          retrievalId: next?.retrievalId || null,
          linkedRetrievalIds: next?.linkedRetrievalIds || null,
          proofRollup,
          getseal: next?.cryptowerk?.getseal || null,
          verificationURL: next?.cryptowerk?.verificationURL || null,
          callbackStoredAt: next?.cryptowerk?.callbackStoredAt || null,
          witness: next?.witness || null,
          hashes: next?.hashes || null,
          sideStatus: next?.sideStatus || null,
        });
        const updateCard = (index, value, meta, tone) => {
          const card = summaryCards[index];
          if (!card) return;
          card.classList.remove('tone-good', 'tone-pending', 'tone-neutral');
          card.classList.add('tone-' + tone);
          const valueNode = card.querySelector('[data-card-value]');
          const metaNode = card.querySelector('[data-card-meta]');
          if (valueNode) valueNode.textContent = value;
          if (metaNode) {
            if (meta) {
              metaNode.textContent = meta;
              metaNode.hidden = false;
            } else {
              metaNode.textContent = '';
              metaNode.hidden = true;
            }
          }
        };
        const initial = ${escapeForScript({
          callbackReceived: !!proof.callbackReceived,
          witnessPresent: !!witness.present,
          isComplete: !!proof.cryptowerk?.isComplete,
          proofCount,
        })};
        const shouldPoll = ${shouldPoll ? 'true' : 'false'};
        if (!shouldPoll) return;

        let attempts = 0;
        const maxAttempts = 360;
        const tick = async () => {
          attempts += 1;
          try {
            const response = await fetch(proofUrl + '?t=' + Date.now(), { cache: 'no-store' });
            if (!response.ok) throw new Error('proof fetch failed');
            const next = await response.json();
            const proofRollup = getPrimaryProofRollup(next);
            const proofCount = proofRollup.reduce((count, document) => {
              const proofs = Array.isArray(document?.proofs) ? document.proofs.length : 0;
              return count + proofs;
            }, 0);
            const witnessReady = !!next?.witness?.present;
            const proofReady = !!next?.cryptowerk?.isComplete;
            const callbackReady = !!next?.callbackReceived;
            const finalReady = witnessReady && proofReady && proofCount > 0;
            const proofStatus = getProofStatusCopy(next, proofCount);

            updateCard(4, proofCount > 0 ? 'Verified' : 'Checking', proofCount > 0 ? 'Receipt available' : null, proofCount > 0 ? 'good' : 'pending');
            updateCard(5, proofStatus.value, proofStatus.meta, proofStatus.tone);

            if (rollupBanner) {
              rollupBanner.textContent = proofCount > 0 ? 'Verified' : 'Waiting for first proof receipt';
              rollupBanner.classList.toggle('pending', proofCount === 0);
            }
            if (rollupNote) {
              rollupNote.textContent = getRollupLeadCopy(next, proofCount);
            }
            if (rollupList) {
              rollupList.innerHTML = renderProofRollupRows(proofRollup);
            }
            if (proofMetadataPill) {
              proofMetadataPill.textContent = finalReady ? 'Ready' : 'Updating';
              proofMetadataPill.classList.remove('good', 'pending');
              proofMetadataPill.classList.add(finalReady ? 'good' : 'pending');
            }
            if (proofMetadataJson) {
              proofMetadataJson.textContent = JSON.stringify(
                buildProofSummary(next, proofRollup),
                null,
                2
              );
            }
            if (bannerTitle) {
              bannerTitle.textContent = finalReady ? 'Evidence package is ready' : 'Some proofs are still updating';
            }
            if (statusKicker) {
              statusKicker.textContent = proofCount > 0 ? 'Verified' : 'Verifying now';
            }
            if (statusLive) {
              statusLive.textContent = 'Live proof check active · last checked ' + formatDate(Date.now());
            }
            if (bannerText) {
              bannerText.textContent = finalReady
                ? callbackReady
                  ? 'Proof of existence is confirmed and proofs are now attached.'
                  : 'Proof of existence is confirmed on CW CW Witness blockchain. Proofs are still rolling in.'
                : proofCount > 0
                  ? 'A proof exists and is ready. This page keeps strengthening the record as more proofs arrive.'
                  : 'This page checks for proof receipts continuously while the evidence package fills in.';
            }
            if (verificationLink && next?.cryptowerk?.verificationURL) {
              verificationLink.href = next.cryptowerk.verificationURL;
            }
            if (finalReady && callbackReady) {
              return;
            }
          } catch (_) {}

          if (attempts < maxAttempts) {
            window.setTimeout(tick, 1000);
          }
        };

        window.setTimeout(tick, 1000);

        document.addEventListener('click', async (event) => {
          const target = event.target;
          if (!(target instanceof HTMLElement)) return;
          const button = target.closest('[data-copy]');
          if (!(button instanceof HTMLElement)) return;
          const value = button.getAttribute('data-copy');
          if (!value || !navigator.clipboard?.writeText) return;
          try {
            await navigator.clipboard.writeText(value);
            const original = button.textContent;
            button.textContent = 'Copied';
            window.setTimeout(() => {
              button.textContent = original;
            }, 1200);
          } catch (_) {}
        });
      })();
    </script>
  </body>
</html>`;
};

export async function cryptowerkEvidenceExportHandler(
  c: Context
): Promise<Response> {
  const retrievalIdOrError = getRequiredRetrievalId(c);
  if (retrievalIdOrError instanceof Response) {
    return retrievalIdOrError;
  }
  const retrievalId = retrievalIdOrError;

  const evidenceExport = await getStoredOrGenerate(
    c,
    getEvidenceExportKey(retrievalId),
    retrievalId
  );

  if (!evidenceExport) {
    return jsonResponse(
      {
        status: 'failure',
        message: `No evidence found for retrievalId ${retrievalId}`,
      },
      404
    );
  }

  return jsonResponse(evidenceExport);
}

export async function cryptowerkEvidenceContentHandler(
  c: Context
): Promise<Response> {
  const retrievalIdOrError = getRequiredRetrievalId(c);
  if (retrievalIdOrError instanceof Response) {
    return retrievalIdOrError;
  }
  const retrievalId = retrievalIdOrError;
  const content = await getStoredOrGenerate(
    c,
    getEvidenceContentKey(retrievalId),
    retrievalId
  );

  if (!content) {
    return jsonResponse(
      {
        status: 'failure',
        message: `No evidence found for retrievalId ${retrievalId}`,
      },
      404
    );
  }

  return jsonResponse(content);
}

export async function cryptowerkEvidenceProofHandler(
  c: Context
): Promise<Response> {
  const retrievalIdOrError = getRequiredRetrievalId(c);
  if (retrievalIdOrError instanceof Response) {
    return retrievalIdOrError;
  }
  const retrievalId = retrievalIdOrError;
  const proof = await getStoredOrGenerate(
    c,
    getEvidenceProofKey(retrievalId),
    retrievalId
  );

  if (!proof) {
    return jsonResponse(
      {
        status: 'failure',
        message: `No evidence found for retrievalId ${retrievalId}`,
      },
      404
    );
  }

  return jsonResponse(proof);
}

export async function cryptowerkC2PAManifestHandler(
  c: Context
): Promise<Response> {
  const retrievalIdOrError = getRequiredRetrievalId(c);
  if (retrievalIdOrError instanceof Response) {
    return retrievalIdOrError;
  }
  const retrievalId = retrievalIdOrError;
  const manifest = await getStoredOrGenerate(
    c,
    getC2PAManifestKey(retrievalId),
    retrievalId
  );

  if (!manifest) {
    return jsonResponse(
      {
        status: 'failure',
        message: `No evidence found for retrievalId ${retrievalId}`,
      },
      404
    );
  }

  return jsonResponse(manifest);
}

export async function cryptowerkEvidenceDownloadHandler(
  c: Context
): Promise<Response> {
  const retrievalIdOrError = getRequiredRetrievalId(c);
  if (retrievalIdOrError instanceof Response) {
    return retrievalIdOrError;
  }
  const retrievalId = retrievalIdOrError;
  const bundle = await getStoredOrGenerate(
    c,
    getEvidenceBundleKey(retrievalId),
    retrievalId
  );

  if (!bundle) {
    return jsonResponse(
      {
        status: 'failure',
        message: `No evidence found for retrievalId ${retrievalId}`,
      },
      404
    );
  }

  return jsonResponse(bundle, 200, {
    'content-disposition': `attachment; filename="evidence-${retrievalId}.json"`,
  });
}

export async function cryptowerkEvidenceInspectHandler(
  c: Context
): Promise<Response> {
  const retrievalId = c.req.param('retrievalId');
  if (!retrievalId) {
    return htmlResponse('<h1>Missing retrievalId</h1>', 400);
  }

  const evidenceExport = await getStoredOrGenerate(
    c,
    getEvidenceExportKey(retrievalId),
    retrievalId
  );
  const proof = await getStoredOrGenerate(
    c,
    getEvidenceProofKey(retrievalId),
    retrievalId
  );
  const content = await getStoredOrGenerate(
    c,
    getEvidenceContentKey(retrievalId),
    retrievalId
  );
  const manifest = (await getStoredOrGenerate(
    c,
    getC2PAManifestKey(retrievalId),
    retrievalId
  )) as DraftC2PAManifest | null;

  if (!evidenceExport || !proof || !content || !manifest) {
    return htmlResponse(
      `<h1>No evidence found for ${escapeHTML(retrievalId)}</h1>`,
      404
    );
  }

  return htmlResponse(
    buildInspectHTML(c, retrievalId, evidenceExport, proof, content, manifest)
  );
}
