#!/usr/bin/env node

import { execFileSync } from 'node:child_process';

function printUsage() {
  console.error(
    [
      'Usage:',
      '  node scripts/get-cw-evidence.mjs <retrievalId> [--env production] [--binding CRYPTOWERK_PROOFS] [--raw]',
      '',
      'Examples:',
      '  node scripts/get-cw-evidence.mjs ri123 --env production',
      '  npm run cw:evidence -- ri123 --env production',
    ].join('\n')
  );
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
  printUsage();
  process.exit(args.length === 0 ? 1 : 0);
}

const retrievalId = args[0];
if (!retrievalId.startsWith('ri')) {
  console.error('Expected a Cryptowerk retrievalId starting with "ri".');
  process.exit(1);
}

let envName = '';
let binding = 'CRYPTOWERK_PROOFS';
let raw = false;

for (let i = 1; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === '--env') {
    envName = args[i + 1] || '';
    i += 1;
  } else if (arg === '--binding') {
    binding = args[i + 1] || binding;
    i += 1;
  } else if (arg === '--raw') {
    raw = true;
  }
}

const key = `cryptowerk/evidence/${retrievalId}.json`;
const wranglerArgs = [
  'kv',
  'key',
  'get',
  '--binding',
  binding,
  key,
  '--remote',
  '--text',
];

if (envName) {
  wranglerArgs.push('--env', envName);
}

try {
  const output = execFileSync('npx', ['wrangler', ...wranglerArgs], {
    encoding: 'utf8',
    stdio: ['inherit', 'pipe', 'inherit'],
  }).trim();

  if (!output) {
    console.error(`No evidence found for ${retrievalId}`);
    process.exit(2);
  }

  if (raw) {
    console.log(output);
    process.exit(0);
  }

  const parsed = JSON.parse(output);
  console.log(JSON.stringify(parsed, null, 2));
} catch (error) {
  const message =
    error && typeof error === 'object' && 'message' in error
      ? error.message
      : String(error);
  console.error(`Failed to fetch evidence for ${retrievalId}`);
  if (message) {
    console.error(message);
  }
  process.exit(1);
}
