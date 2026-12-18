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
export declare class LocalAnchor implements TrustAnchor {
    readonly kind: 'local';
    private readonly certsDir;
    constructor(dataDir: string);
    issueCert(domain: string): Promise<TlsCredentials>;
    getRootCaPath(): string;
    /**
     * Installs the local Root CA into the host OS trust store so browsers
     * trust `.av` HTTPS certificates without NET::ERR_CERT_AUTHORITY_INVALID.
     */
    installRootCa(): {
        platform: string;
        caPath: string;
        command: string;
    };
    private ensureRootCa;
}
/**
 * AcmeAnchor handles optional public-web TLS via Let's Encrypt (ACME).
 * Even when exposed publicly, served content remains a verified .av/.holo artifact.
 */
export declare class AcmeAnchor implements TrustAnchor {
    readonly kind: 'acme';
    private readonly email;
    private readonly directoryUrl;
    constructor(options: {
        email: string;
        directoryUrl?: string;
    });
    issueCert(domain: string): Promise<TlsCredentials>;
}
