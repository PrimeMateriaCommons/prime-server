import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export interface NodeAvPayload {
  tensors: {
    code: string; // base64-encoded index.js
    runtime?: string; // base64-encoded node binary (required)
  };
  meta?: {
    entrypoint?: string;
  };
}

function safeResolveInside(baseDir: string, relPath: string): string {
  if (path.isAbsolute(relPath) || relPath.includes('..')) {
    throw new Error(`PATH_TRAVERSAL_REJECTED: ${relPath}`);
  }
  const resolved = path.resolve(baseDir, relPath);
  if (!resolved.startsWith(baseDir + path.sep)) {
    throw new Error(`PATH_TRAVERSAL_REJECTED: ${relPath}`);
  }
  return resolved;
}

export async function runNodeAv(
  payload: NodeAvPayload,
  requestPath = '/',
  signal?: AbortSignal,
): Promise<{ status: number; body: string }> {
  if (!payload.tensors?.runtime) {
    throw new Error('MISSING_NODE_RUNTIME');
  }

  const codeBuf = Buffer.from(payload.tensors.code, 'base64');
  const contentHash = createHash('sha256').update(codeBuf).digest('hex').slice(0, 16);
  const runDir = path.join('/tmp', 'av-run', contentHash);
  fs.mkdirSync(runDir, { recursive: true });

  const entryPath = safeResolveInside(runDir, 'index.js');
  fs.writeFileSync(entryPath, codeBuf);

  const nodeBin = safeResolveInside(runDir, 'node');
  fs.writeFileSync(nodeBin, Buffer.from(payload.tensors.runtime, 'base64'));
  fs.chmodSync(nodeBin, 0o755);

  const child = spawn(nodeBin, ['index.js'], {
    cwd: runDir,
    env: { PORT: '0', NODE_ENV: 'production' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  const killChild = () => {
    if (!child.killed) child.kill('SIGKILL');
  };
  signal?.addEventListener('abort', killChild, { once: true });

  try {
    const port = await new Promise<number>((resolve, reject) => {
      const timer = setTimeout(() => {
        killChild();
        reject(new Error('504 Gateway Timeout: node.av boot timeout'));
      }, 5000);
      let buf = '';
      child.stdout.on('data', (chunk: Buffer) => {
        buf += chunk.toString('utf8');
        const m = buf.match(/LISTENING:(\d+)/);
        if (m) {
          clearTimeout(timer);
          resolve(Number(m[1]));
        }
      });
      child.on('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`node.av exited early with code ${code}`));
      });
    });

    const res = await fetch(`http://127.0.0.1:${port}${requestPath}`, { signal });
    const body = await res.text();
    return { status: res.status, body };
  } finally {
    signal?.removeEventListener('abort', killChild);
    killChild();
    fs.rmSync(runDir, { recursive: true, force: true });
  }
}
