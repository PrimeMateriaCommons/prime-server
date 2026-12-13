import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export interface TlsCredentials {
  cert: string;
  key: string;
  ca?: string;
  domain: string;
  anchorType: 'local' | 'acme';
}

export interface TrustAnchor {
  readonly kind: 'local' | 'acme';
  issueCert(domain: string): Promise<TlsCredentials>;
}

/**
 * LocalAnchor issues zero-cost offline TLS certificates for `.av` domains
 * using a local Root CA (via `mkcert` if present, or `openssl` self-signed CA).
 */
export class LocalAnchor implements TrustAnchor {
  readonly kind = 'local' as const;
  private readonly certsDir: string;

  constructor(dataDir: string) {
    this.certsDir = join(dataDir, 'certs');
    mkdirSync(this.certsDir, { recursive: true });
  }

  async issueCert(domain: string): Promise<TlsCredentials> {
    if (!domain.endsWith('.av') && domain !== 'localhost') {
      throw new Error(`LocalAnchor only issues certificates for .av domains or localhost, got: ${domain}`);
    }

    const safeName = domain.replace(/[^a-zA-Z0-9.-]/g, '_');
    const certPath = join(this.certsDir, `${safeName}.crt`);
    const keyPath = join(this.certsDir, `${safeName}.key`);
    const caPath = join(this.certsDir, 'rootCA.crt');

    if (existsSync(certPath) && existsSync(keyPath)) {
      return {
        cert: readFileSync(certPath, 'utf8'),
        key: readFileSync(keyPath, 'utf8'),
        ca: existsSync(caPath) ? readFileSync(caPath, 'utf8') : undefined,
        domain,
        anchorType: 'local',
      };
    }

    this.ensureRootCa(caPath);
    const caKeyPath = join(this.certsDir, 'rootCA.key');

    // Generate leaf key and CSR, then sign with local Root CA
    const csrPath = join(this.certsDir, `${safeName}.csr`);
    execFileSync('openssl', [
      'req', '-new', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath,
      '-out', csrPath,
      '-subj', `/CN=${domain}/O=Prime-Server Local Anchor`,
    ], { stdio: 'ignore' });

    execFileSync('openssl', [
      'x509', '-req', '-in', csrPath,
      '-CA', caPath, '-CAkey', caKeyPath, '-CAcreateserial',
      '-out', certPath, '-days', '365', '-sha256',
    ], { stdio: 'ignore' });

    return {
      cert: readFileSync(certPath, 'utf8'),
      key: readFileSync(keyPath, 'utf8'),
      ca: readFileSync(caPath, 'utf8'),
      domain,
      anchorType: 'local',
    };
  }

  getRootCaPath(): string {
    const caPath = join(this.certsDir, 'rootCA.crt');
    this.ensureRootCa(caPath);
    return caPath;
  }

  /**
   * Installs the local Root CA into the host OS trust store so browsers
   * trust `.av` HTTPS certificates without NET::ERR_CERT_AUTHORITY_INVALID.
   */
  installRootCa(): { platform: string; caPath: string; command: string } {
    const caPath = this.getRootCaPath();
    const platform = process.platform;

    if (platform === 'darwin') {
      execFileSync('security', ['add-trusted-cert', '-d', '-r', 'trustRoot', '-k', '/Library/Keychains/System.keychain', caPath], { stdio: 'inherit' });
      return { platform, caPath, command: 'security add-trusted-cert' };
    }
    if (platform === 'win32') {
      execFileSync('certutil', ['-addstore', '-f', 'ROOT', caPath], { stdio: 'inherit' });
      return { platform, caPath, command: 'certutil -addstore -f ROOT' };
    }
    // Linux: try `trust anchor` (p11-kit) first, then `update-ca-certificates`
    try {
      execFileSync('trust', ['anchor', '--store', caPath], { stdio: 'inherit' });
      return { platform, caPath, command: 'trust anchor --store' };
    } catch {
      execFileSync('sudo', ['cp', caPath, '/usr/local/share/ca-certificates/prime-server-root-ca.crt'], { stdio: 'inherit' });
      execFileSync('sudo', ['update-ca-certificates'], { stdio: 'inherit' });
      return { platform, caPath, command: 'update-ca-certificates' };
    }
  }

  private ensureRootCa(caPath: string): void {
    const caKeyPath = join(this.certsDir, 'rootCA.key');
    if (existsSync(caPath) && existsSync(caKeyPath)) {
      return;
    }

    execFileSync('openssl', [
      'req', '-x509', '-new', '-nodes', '-newkey', 'rsa:2048',
      '-keyout', caKeyPath,
      '-out', caPath,
      '-days', '3650',
      '-subj', '/CN=Prime-Server Local Root CA/O=PIRTM Sovereign Compute',
    ], { stdio: 'ignore' });
  }
}

/**
 * AcmeAnchor handles optional public-web TLS via Let's Encrypt (ACME).
 * Even when exposed publicly, served content remains a verified .av/.holo artifact.
 */
export class AcmeAnchor implements TrustAnchor {
  readonly kind = 'acme' as const;
  private readonly email: string;
  private readonly directoryUrl: string;

  constructor(options: { email: string; directoryUrl?: string }) {
    this.email = options.email;
    this.directoryUrl = options.directoryUrl ?? 'https://acme-v02.api.letsencrypt.org/directory';
  }

  async issueCert(domain: string): Promise<TlsCredentials> {
    if (domain.endsWith('.av')) {
      throw new Error(`AcmeAnchor cannot issue public certs for sovereign .av domain: ${domain}`);
    }
    throw new Error(
      `AcmeAnchor (${this.directoryUrl}, contact=${this.email}) requires an active ACME HTTP-01 challenge listener for ${domain}.`,
    );
  }
}
