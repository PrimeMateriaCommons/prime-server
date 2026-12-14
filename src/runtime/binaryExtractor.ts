import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface ToolchainAvPayload {
  tensors: {
    binary_base64: string;
    type: string;
  };
  meta: {
    package: string;
  };
}

export async function runToolchainAv(avArtifact: ToolchainAvPayload, args: string[]): Promise<string> {
  if (avArtifact.tensors?.type !== 'executable' || !avArtifact.tensors?.binary_base64) {
    throw new Error('INVALID_TOOLCHAIN_ARTIFACT');
  }
  const binBuf = Buffer.from(avArtifact.tensors.binary_base64, 'base64');
  const contentHash = createHash('sha256').update(binBuf).digest('hex').slice(0, 16);
  const tmpDir = path.join('/tmp', 'av-toolchain', contentHash);
  const pkgName = path.basename(avArtifact.meta?.package || 'av-tool');
  const binaryPath = path.join(tmpDir, pkgName);

  fs.mkdirSync(tmpDir, { recursive: true });
  fs.writeFileSync(binaryPath, binBuf);
  fs.chmodSync(binaryPath, 0o755);

  try {
    return execFileSync(binaryPath, args, { encoding: 'utf8', timeout: 5000 });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
