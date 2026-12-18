#!/usr/bin/env node
import { execSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { canonicalObject } from '../src/mail/canonical.ts';
import { keygen, signMailboxContract, verifyMailboxContract } from '../src/mail/identity.ts';
import { deriveAddress } from '../src/mail/address.ts';
import { TokenBucketLimiter } from '../src/mail/ratelimit.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, '..');

function bench(name, iterations, fn) {
  const start = performance.now();
  for (let i = 0; i < iterations; i++) fn(i);
  const elapsedMs = performance.now() - start;
  const opsPerSec = Math.round((iterations / elapsedMs) * 1000);
  const usPerOp = ((elapsedMs * 1000) / iterations).toFixed(2);
  return { name, iterations, elapsedMs: elapsedMs.toFixed(2), opsPerSec, usPerOp };
}

// 1. Run test suite
const testOut = execSync('npm test', { cwd: rootDir, encoding: 'utf8' });
const testsMatch = testOut.match(/ℹ tests (\d+)/);
const suitesMatch = testOut.match(/ℹ suites (\d+)/);
const passMatch = testOut.match(/ℹ pass (\d+)/);
const failMatch = testOut.match(/ℹ fail (\d+)/);
const durMatch = testOut.match(/ℹ duration_ms ([0-9.]+)/);

const totalTests = testsMatch ? testsMatch[1] : '?';
const totalSuites = suitesMatch ? suitesMatch[1] : '?';
const passed = passMatch ? passMatch[1] : '?';
const failed = failMatch ? failMatch[1] : '?';
const durationMs = durMatch ? Number(durMatch[1]).toFixed(1) : '?';

// 2. Run micro-benchmarks
const kp = keygen();
const addr = deriveAddress(kp.publicKey, 1);
const unsigned = {
  av: 'av/mailbox/v1',
  address: addr,
  owner_key: kp.publicKey,
  hosts: ['https://h1.example'],
  generation: 1,
  policy: { accept: 'open', receipt: 'optional' },
};
const signed = signMailboxContract(unsigned, kp.privateKey);
const limiter = new TokenBucketLimiter({ capacity: 1_000_000, refillPerSec: 100_000 });

const benchmarks = [
  bench('canonicalObject (mailbox)', 1000, () => canonicalObject(unsigned)),
  bench('signMailboxContract (Ed25519)', 500, () => signMailboxContract(unsigned, kp.privateKey)),
  bench('verifyMailboxContract (Ed25519)', 500, () => verifyMailboxContract(signed)),
  bench('TokenBucketLimiter.consume', 10000, (i) => limiter.consume(`ip:${i % 100}`)),
];

const head = execSync('git rev-parse --short HEAD', { cwd: rootDir, encoding: 'utf8' }).trim();
const ts = new Date().toISOString();

const md = [
  `# prime-server CI & Benchmark Report`,
  ``,
  `- **Timestamp:** ${ts}`,
  `- **Git HEAD:** \`${head}\``,
  `- **Test Suite:** ${passed}/${totalTests} passed (${failed} failed) across ${totalSuites} suites in ${durationMs} ms`,
  ``,
  `## Benchmarks`,
  ``,
  `| Benchmark | Iterations | Total (ms) | Throughput (ops/s) | Avg (us/op) |`,
  `| --- | ---: | ---: | ---: | ---: |`,
  ...benchmarks.map(
    (b) => `| ${b.name} | ${b.iterations} | ${b.elapsedMs} | ${b.opsPerSec} | ${b.usPerOp} |`,
  ),
  ``,
].join('\n');

mkdirSync(join(rootDir, 'reports'), { recursive: true });
const reportPath = join(rootDir, 'reports', 'ci-report.md');
writeFileSync(reportPath, md, 'utf8');
console.log(md);
