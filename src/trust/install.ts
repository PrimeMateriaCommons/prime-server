import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { LocalAnchor } from './anchor.ts';

function parsePortArg(argv: string[]): number {
  const idx = argv.indexOf('--port');
  if (idx !== -1 && argv[idx + 1]) {
    const parsed = Number(argv[idx + 1]);
    if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
      return parsed;
    }
    throw new Error(`Invalid --port value: ${argv[idx + 1]}`);
  }
  return Number(process.env.PRIME_DNS_PORT ?? 5353);
}

const dataDir = process.env.PRIME_DATA_DIR ?? join(process.cwd(), '.prime-server');
const dnsPort = parsePortArg(process.argv);

const anchor = new LocalAnchor(dataDir);
const result = anchor.installRootCa();
console.log(`[prime-server] Installed Root CA (${result.caPath}) via ${result.command} on ${result.platform}`);

// Configure OS DNS routing for *.av -> 127.0.0.1
if (process.platform === 'darwin') {
  execFileSync('sudo', ['mkdir', '-p', '/etc/resolver'], { stdio: 'inherit' });
  execFileSync(
    'sudo',
    ['sh', '-c', `printf "nameserver 127.0.0.1\\nport ${dnsPort}\\n" > /etc/resolver/av`],
    { stdio: 'inherit' },
  );
  console.log(`[prime-server] Configured /etc/resolver/av -> 127.0.0.1:${dnsPort}`);
} else if (process.platform === 'linux') {
  execFileSync('sudo', ['mkdir', '-p', '/etc/systemd/resolved.conf.d'], { stdio: 'inherit' });
  execFileSync(
    'sudo',
    [
      'sh',
      '-c',
      `printf "[Resolve]\\nDNS=127.0.0.1:${dnsPort}\\nDomains=~av\\n" > /etc/systemd/resolved.conf.d/av.conf`,
    ],
    { stdio: 'inherit' },
  );
  execFileSync('sudo', ['systemctl', 'restart', 'systemd-resolved'], { stdio: 'inherit' });
  console.log(`[prime-server] Configured systemd-resolved for ~av -> 127.0.0.1:${dnsPort}`);
} else if (process.platform === 'win32') {
  execFileSync(
    'powershell.exe',
    ['-NoProfile', '-Command', "Add-DnsClientNrptRule -Namespace '.av' -NameServers '127.0.0.1'"],
    { stdio: 'inherit' },
  );
  console.log('[prime-server] Configured Windows NRPT rule for .av -> 127.0.0.1 (port 53)');
} else {
  console.log(`[prime-server] Configure your OS DNS to route *.av to 127.0.0.1:${dnsPort}`);
}
