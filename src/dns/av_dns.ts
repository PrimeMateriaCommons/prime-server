import { createSocket, type Socket } from 'node:dgram';

export interface AvDnsServer {
  socket: Socket;
  port: number;
  close: () => Promise<void>;
}

function parseDnsName(buf: Buffer, offset: number): { name: string; nextOffset: number } {
  const labels: string[] = [];
  let pos = offset;
  while (pos < buf.length) {
    const len = buf[pos];
    if (len === 0) {
      pos += 1;
      break;
    }
    labels.push(buf.subarray(pos + 1, pos + 1 + len).toString('ascii'));
    pos += 1 + len;
  }
  return { name: labels.join('.').toLowerCase(), nextOffset: pos };
}

type DnsAnswerMode = 'a-loopback' | 'noerror-empty' | 'nxdomain';

function buildDnsResponse(query: Buffer, mode: DnsAnswerMode): Buffer {
  const header = Buffer.alloc(12);
  query.copy(header, 0, 0, 2); // Transaction ID
  // 0x8180 = NOERROR, 0x8183 = NXDOMAIN
  header.writeUInt16BE(mode === 'nxdomain' ? 0x8183 : 0x8180, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT = 1
  header.writeUInt16BE(mode === 'a-loopback' ? 1 : 0, 6); // ANCOUNT
  header.writeUInt16BE(0, 8); // NSCOUNT
  header.writeUInt16BE(0, 10); // ARCOUNT

  const { nextOffset } = parseDnsName(query, 12);
  const question = query.subarray(12, nextOffset + 4);

  if (mode !== 'a-loopback') {
    return Buffer.concat([header, question]);
  }

  // Answer: pointer to name at offset 12 (0xC00C), Type A (1), Class IN (1), TTL 60, RDLENGTH 4, 127.0.0.1
  const answer = Buffer.from([
    0xc0, 0x0c,
    0x00, 0x01,
    0x00, 0x01,
    0x00, 0x00, 0x00, 0x3c,
    0x00, 0x04,
    127, 0, 0, 1,
  ]);

  return Buffer.concat([header, question, answer]);
}

/**
 * Starts a local UDP DNS server that resolves `*.av` domains to `127.0.0.1`.
 */
export async function startAvDnsServer(options?: { host?: string; port?: number }): Promise<AvDnsServer> {
  const host = options?.host ?? '127.0.0.1';
  const port = options?.port ?? 5353;
  const socket = createSocket('udp4');

  socket.on('message', (msg, rinfo) => {
    if (msg.length < 17) return;
    const { name, nextOffset } = parseDnsName(msg, 12);
    const qtype = nextOffset + 2 <= msg.length ? msg.readUInt16BE(nextOffset) : 0;
    let mode: DnsAnswerMode = 'nxdomain';
    if (name.endsWith('.av')) {
      if (qtype === 1) mode = 'a-loopback'; // A
      else if (qtype === 28) mode = 'noerror-empty'; // AAAA -> NOERROR with 0 answers
    }
    const response = buildDnsResponse(msg, mode);
    socket.send(response, rinfo.port, rinfo.address);
  });

  await new Promise<void>((resolve, reject) => {
    socket.once('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'EACCES') {
        reject(
          new Error(
            `EACCES binding DNS port ${port}. Run with elevated privileges (sudo), grant CAP_NET_BIND_SERVICE, or use high port 5353.`,
          ),
        );
      } else {
        reject(err);
      }
    });
    socket.bind(port, host, () => {
      socket.removeAllListeners('error');
      resolve();
    });
  });

  const addr = socket.address();
  return {
    socket,
    port: typeof addr === 'object' ? addr.port : port,
    close: () => new Promise((resolve) => socket.close(() => resolve())),
  };
}
