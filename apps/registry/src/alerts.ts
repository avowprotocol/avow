import { randomUUID } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import { decode, thumbprint, type CardPayload, type Jwk } from '@avowprotocol/sdk';
import { rateLimiter } from './limits.js';
import type { CardRecord, Level } from './store.js';

export type SmtpSecurity = 'starttls' | 'ssl' | 'none';

export interface SmtpConfig {
  host: string;
  port: number;
  sender: string;
  /** Registry owner recipient addresses (always alerted on any key change). */
  to: string[];
  username?: string;
  password?: string;
  security: SmtpSecurity;
  timeoutMs?: number;
}

export interface EmailMessage {
  from: string;
  to: string[];
  subject: string;
  body: string;
  date?: Date;
  messageId?: string;
}

export interface KeyChangeEvent {
  agentId: string;
  domain: string;
  previousLevel: Level;
  newLevel: Level;
  previousOperatorId: string;
  newOperatorId: string;
  operatorKeyChanged: boolean;
  previousOperatorKid: string | null;
  previousOperatorKey: string | null;
  newOperatorKid: string | null;
  newOperatorKey: string | null;
  agentKeysChanged: boolean;
  addedAgentKeys: string[];
  removedAgentKeys: string[];
  /** Previous card's contact email ONLY when the previous card was domain-verified (L1-L3). */
  notifyContactEmail: string | null;
  cardUrl: string;
  at: number;
}

export interface KeyChangeMailerOptions extends SmtpConfig {
  send?: (msg: EmailMessage) => Promise<void>;
  /** Base retry delay in milliseconds (doubles/scales per attempt). */
  retryBaseMs?: number;
  maxRetries?: number;
  maxQueue?: number;
  /** Max alerts sent per hour to any single external card contact email. */
  contactLimitPerHour?: number;
  now?: () => number;
  onError?: (err: string, event: KeyChangeEvent) => void;
}

export interface KeyChangeMailer {
  notify(event: KeyChangeEvent): void;
  drain(): Promise<void>;
  stop(): void;
  readonly lastError: string | null;
  readonly droppedCount: number;
  readonly pendingCount: number;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_SMTP_REPLY_BYTES = 64 * 1024;
const MAX_QUEUE_DEFAULT = 1000;
const MAX_RETRIES_DEFAULT = 3;
const RETRY_BASE_MS_DEFAULT = 5_000;
const CONTACT_LIMIT_PER_HOUR_DEFAULT = 10;

const EMAIL_LOCAL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/;
const EMAIL_DOMAIN_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const HAS_CONTROL_RE = /[\r\n\0-\x1f\x7f]/;
const CONTROL_RE = /[\r\n\0-\x1f\x7f]+/g;

/** Strict single-address email validator (rejects display names, angle brackets, CR/LF, and whitespace). */
export function isValidEmail(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  if (value.length < 6 || value.length > 254) return false;
  if (HAS_CONTROL_RE.test(value)) return false;
  const at = value.indexOf('@');
  if (at <= 0 || at !== value.lastIndexOf('@')) return false;
  const local = value.slice(0, at);
  const domain = value.slice(at + 1);
  if (local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
  if (!EMAIL_LOCAL_RE.test(local)) return false;
  if (domain.length > 253 || !EMAIL_DOMAIN_RE.test(domain)) return false;
  return true;
}

/** Strips CR, LF, and ASCII control characters so untrusted values cannot inject email headers. */
export function sanitizeHeaderValue(value: string, maxLength = 200): string {
  const cleaned = value.replace(CONTROL_RE, ' ').replace(/\s+/g, ' ').trim();
  return cleaned.length > maxLength ? `${cleaned.slice(0, maxLength - 3)}...` : cleaned;
}

function sanitizeLineValue(value: string, maxLength = 200): string {
  return sanitizeHeaderValue(value, maxLength);
}

function isEd25519Public(jwk: unknown): jwk is Jwk {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) return false;
  const k = jwk as Record<string, unknown>;
  return k.kty === 'OKP' && k.crv === 'Ed25519' && typeof k.x === 'string' && k.x.length > 0;
}

function safeKidOf(jws: string): string | null {
  try {
    const kid = decode(jws).header.kid;
    return typeof kid === 'string' && kid.length > 0 ? kid : null;
  } catch {
    return null;
  }
}

async function agentKeyThumbprints(payload: CardPayload | Record<string, unknown>): Promise<string[]> {
  const set = (payload as { keys?: { keys?: unknown } }).keys;
  if (!set || !Array.isArray(set.keys)) return [];
  const out = new Set<string>();
  for (const raw of set.keys) {
    if (!isEd25519Public(raw)) continue;
    try {
      out.add(await thumbprint(raw));
    } catch {
      // Ignore malformed legacy entries so diffing never breaks card updates.
    }
  }
  return [...out].sort();
}

function uniqueEmails(list: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const addr of list) {
    const key = addr.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(addr);
  }
  return out;
}

/**
 * Compares the previously stored card with the accepted updated card.
 * Returns a KeyChangeEvent if the operator signing key or agent public key set changed; otherwise null.
 */
export async function diffCardKeys(
  existing: CardRecord,
  updated: CardRecord,
  publicUrl: string,
  at: number,
): Promise<KeyChangeEvent | null> {
  const previousOperatorKid = safeKidOf(existing.jws);
  const newOperatorKid = safeKidOf(updated.jws);
  const previousOperatorKey = existing.ownerKey ?? null;
  const newOperatorKey = updated.ownerKey ?? null;

  let operatorKeyChanged = false;
  if (previousOperatorKey && newOperatorKey) {
    operatorKeyChanged = previousOperatorKey !== newOperatorKey;
  } else if (previousOperatorKey || newOperatorKey) {
    // Legacy record without stored thumbprint: SDK keys use the thumbprint as kid.
    // Match against either the new thumbprint or the new kid to avoid a false positive
    // on the first update of a legacy card with a custom kid label; ownerKey is pinned from then on.
    const known = previousOperatorKey ?? newOperatorKey;
    const legacyKid = previousOperatorKey ? newOperatorKid : previousOperatorKid;
    const otherKid = previousOperatorKey ? previousOperatorKid : newOperatorKid;
    operatorKeyChanged = legacyKid !== known && legacyKid !== otherKid;
  } else {
    operatorKeyChanged = previousOperatorKid !== newOperatorKid;
  }

  const [prevAgentKeys, nextAgentKeys] = await Promise.all([
    agentKeyThumbprints(existing.payload),
    agentKeyThumbprints(updated.payload),
  ]);
  const prevSet = new Set(prevAgentKeys);
  const nextSet = new Set(nextAgentKeys);
  const addedAgentKeys = nextAgentKeys.filter((k) => !prevSet.has(k));
  const removedAgentKeys = prevAgentKeys.filter((k) => !nextSet.has(k));
  const agentKeysChanged = addedAgentKeys.length > 0 || removedAgentKeys.length > 0;

  if (!operatorKeyChanged && !agentKeysChanged) return null;

  // Never trust an unverified L0 card's contact.email as an outbound email target (prevents spam relay abuse).
  const prevContact = (existing.payload as { contact?: { email?: unknown } }).contact?.email;
  const notifyContactEmail = existing.level !== 'L0' && isValidEmail(prevContact) ? prevContact : null;

  const previousOperatorId = typeof existing.payload?.iss === 'string' ? existing.payload.iss : '';
  const newOperatorId = typeof updated.payload?.iss === 'string' ? updated.payload.iss : '';
  const base = publicUrl.replace(/\/$/, '');

  return {
    agentId: updated.id,
    domain: updated.domain,
    previousLevel: existing.level,
    newLevel: updated.level,
    previousOperatorId,
    newOperatorId,
    operatorKeyChanged,
    previousOperatorKid,
    previousOperatorKey,
    newOperatorKid,
    newOperatorKey,
    agentKeysChanged,
    addedAgentKeys,
    removedAgentKeys,
    notifyContactEmail,
    cardUrl: `${base}/api/v1/cards/${encodeURIComponent(updated.id)}`,
    at,
  };
}

/** Formats a plain-text (non-HTML) alert email with CRLF-safe headers and actionable details. */
export function formatKeyChangeEmail(event: KeyChangeEvent, from: string, to: string[]): EmailMessage {
  const safeAgentId = sanitizeLineValue(event.agentId, 160);
  const safeDomain = sanitizeLineValue(event.domain, 120);
  const levelLabel = event.previousLevel === event.newLevel
    ? event.newLevel
    : `${event.previousLevel} -> ${event.newLevel}`;
  const subject = sanitizeHeaderValue(`[Avow] Key changed for agent ${safeAgentId} (${levelLabel})`, 200);

  const lines: string[] = [
    'A registered Agent Card had its signing or agent key changed on the Avow registry.',
    '',
    `Agent ID: ${safeAgentId}`,
    `Operator domain: ${safeDomain}`,
    `Assurance level: ${levelLabel}`,
    `Time (UTC): ${new Date(event.at * 1000).toISOString()}`,
    '',
    'Changes detected:',
  ];

  if (event.operatorKeyChanged) {
    lines.push('- Operator signing key: CHANGED');
    lines.push(`  Previous: kid=${sanitizeLineValue(event.previousOperatorKid ?? 'unknown', 120)} thumbprint=${sanitizeLineValue(event.previousOperatorKey ?? 'unknown (legacy record)', 120)}`);
    lines.push(`  New:      kid=${sanitizeLineValue(event.newOperatorKid ?? 'unknown', 120)} thumbprint=${sanitizeLineValue(event.newOperatorKey ?? 'unknown', 120)}`);
  }

  if (event.previousOperatorId && event.newOperatorId && event.previousOperatorId !== event.newOperatorId) {
    lines.push(`- Operator ID: ${sanitizeLineValue(event.previousOperatorId, 160)} -> ${sanitizeLineValue(event.newOperatorId, 160)}`);
  }

  if (event.agentKeysChanged) {
    lines.push('- Agent public keys: CHANGED');
    lines.push(`  Added:   ${event.addedAgentKeys.length ? event.addedAgentKeys.map((k) => sanitizeLineValue(k, 120)).join(', ') : 'none'}`);
    lines.push(`  Removed: ${event.removedAgentKeys.length ? event.removedAgentKeys.map((k) => sanitizeLineValue(k, 120)).join(', ') : 'none'}`);
  }

  lines.push('');
  lines.push(`Card URL: ${sanitizeLineValue(event.cardUrl, 300)}`);
  lines.push('');
  lines.push('If you did not make this change, inspect your operator keys and /.well-known/avow/jwks.json immediately, and publish a revocation for the compromised key or card.');
  lines.push('');
  lines.push('Sent by Avow Registry.');

  return {
    from,
    to,
    subject,
    body: lines.join('\n'),
  };
}

function validateSmtpConfig(config: SmtpConfig): void {
  if (!config.host || /[\s\r\n\0]/.test(config.host)) {
    throw new Error('AVOW_SMTP_HOST must be a non-empty hostname or IP without whitespace.');
  }
  if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) {
    throw new Error('AVOW_SMTP_PORT must be an integer between 1 and 65535.');
  }
  if (config.security !== 'starttls' && config.security !== 'ssl' && config.security !== 'none') {
    throw new Error('AVOW_SMTP_SECURITY must be one of: starttls, ssl, none.');
  }
  if (!isValidEmail(config.sender)) {
    throw new Error('AVOW_SMTP_FROM must be a valid single email address.');
  }
  if (!Array.isArray(config.to)) {
    throw new Error('AVOW_SMTP_TO must be a list of valid email addresses.');
  }
  for (const addr of config.to) {
    if (!isValidEmail(addr)) throw new Error('AVOW_SMTP_TO contains an invalid email address.');
  }
  if (config.password && !config.username) {
    throw new Error('AVOW_SMTP_USER is required when AVOW_SMTP_PASSWORD is set.');
  }
  if (config.security === 'none' && (config.username || config.password)) {
    throw new Error('Refusing to send SMTP credentials without TLS (set AVOW_SMTP_SECURITY to starttls or ssl).');
  }
}

/** Parses and strictly validates AVOW_SMTP_* environment variables. Returns null when alerts are disabled. */
export function loadAlertConfig(env: NodeJS.ProcessEnv = process.env): SmtpConfig | null {
  const host = env.AVOW_SMTP_HOST?.trim() ?? '';
  const toRaw = env.AVOW_SMTP_TO?.trim() ?? '';
  if (!host) {
    if (toRaw) throw new Error('AVOW_SMTP_TO is set, but AVOW_SMTP_HOST is missing.');
    return null;
  }

  const securityRaw = (env.AVOW_SMTP_SECURITY ?? 'starttls').trim().toLowerCase();
  if (securityRaw !== 'starttls' && securityRaw !== 'ssl' && securityRaw !== 'none') {
    throw new Error('AVOW_SMTP_SECURITY must be one of: starttls, ssl, none.');
  }
  const security = securityRaw as SmtpSecurity;

  const defaultPort = security === 'ssl' ? 465 : security === 'none' ? 25 : 587;
  const portRaw = env.AVOW_SMTP_PORT?.trim();
  const port = portRaw ? Number(portRaw) : defaultPort;

  const sender = env.AVOW_SMTP_FROM?.trim() ?? '';
  if (!sender) {
    throw new Error('AVOW_SMTP_FROM must be set when AVOW_SMTP_HOST is configured.');
  }

  const to = uniqueEmails(toRaw.split(',').map((s) => s.trim()).filter(Boolean));
  if (!to.length) {
    throw new Error('AVOW_SMTP_TO must list at least one owner email address when AVOW_SMTP_HOST is configured.');
  }

  const username = env.AVOW_SMTP_USER?.trim() || undefined;
  const password = env.AVOW_SMTP_PASSWORD || undefined;

  const config: SmtpConfig = { host, port, sender, to, username, password, security };
  validateSmtpConfig(config);
  return config;
}

/** Formats an RFC 5322 message with SMTP dot-stuffing (RFC 5321 §4.5.2). */
function serializeRfc5322(msg: EmailMessage): string {
  if (!isValidEmail(msg.from)) throw new Error('Invalid sender email address.');
  if (!msg.to.length || msg.to.some((addr) => !isValidEmail(addr))) throw new Error('Invalid recipient email address.');

  const senderDomain = msg.from.slice(msg.from.lastIndexOf('@') + 1);
  const messageId = sanitizeHeaderValue(msg.messageId ?? `<${randomUUID()}@${senderDomain}>`, 240);
  const date = (msg.date ?? new Date()).toUTCString();
  const subject = sanitizeHeaderValue(msg.subject, 200);

  const headers = [
    `From: ${msg.from}`,
    `To: ${msg.to.join(', ')}`,
    `Subject: ${subject}`,
    `Date: ${date}`,
    `Message-ID: ${messageId}`,
    'Auto-Submitted: auto-generated',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
  ];

  const bodyLines = msg.body.replace(/\r\n|\r|\n/g, '\n').split('\n');
  const stuffed = [...headers, '', ...bodyLines].map((line) => (line.startsWith('.') ? `.${line}` : line));
  return `${stuffed.join('\r\n')}\r\n.\r\n`;
}

class SmtpLineReader {
  private buffer = '';
  private queue: string[] = [];
  private waiter: { resolve: (line: string) => void; reject: (err: Error) => void } | null = null;
  private failure: Error | null = null;
  private readonly onData: (chunk: Buffer) => void;
  private readonly onError: (err: Error) => void;
  private readonly onClose: () => void;

  constructor(private readonly socket: net.Socket | tls.TLSSocket) {
    this.onData = (chunk: Buffer) => {
      this.buffer += chunk.toString('utf8');
      if (this.buffer.length > MAX_SMTP_REPLY_BYTES) {
        this.fail(new Error('SMTP server reply exceeded size limit'));
        return;
      }
      while (true) {
        const idx = this.buffer.indexOf('\n');
        if (idx === -1) break;
        const line = this.buffer.slice(0, idx).replace(/\r$/, '');
        this.buffer = this.buffer.slice(idx + 1);
        if (this.waiter) {
          const w = this.waiter;
          this.waiter = null;
          w.resolve(line);
        } else {
          this.queue.push(line);
        }
      }
    };
    this.onError = (err: Error) => this.fail(err);
    this.onClose = () => this.fail(new Error('SMTP connection closed unexpectedly'));

    socket.on('data', this.onData);
    socket.on('error', this.onError);
    socket.on('close', this.onClose);
  }

  private fail(err: Error): void {
    if (this.failure) return;
    this.failure = err;
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w.reject(err);
    }
  }

  private nextLine(): Promise<string> {
    if (this.queue.length > 0) return Promise.resolve(this.queue.shift()!);
    if (this.failure) return Promise.reject(this.failure);
    return new Promise((resolve, reject) => {
      this.waiter = { resolve, reject };
    });
  }

  async readReply(): Promise<{ code: number; lines: string[] }> {
    const lines: string[] = [];
    while (true) {
      const line = await this.nextLine();
      if (!/^\d{3}[ -]/.test(line)) {
        throw new Error('Malformed SMTP server reply');
      }
      lines.push(line);
      if (lines.length > 200) throw new Error('SMTP server reply had too many lines');
      if (line[3] === ' ') {
        return { code: Number(line.slice(0, 3)), lines };
      }
    }
  }

  detach(): void {
    this.socket.off('data', this.onData);
    this.socket.off('error', this.onError);
    this.socket.off('close', this.onClose);
  }
}

function writeRaw(socket: net.Socket | tls.TLSSocket, data: string): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.write(data, 'utf8', (err) => (err ? reject(err) : resolve()));
  });
}

function ehloDomainFor(sender: string): string {
  const domain = sender.slice(sender.lastIndexOf('@') + 1).replace(/[^A-Za-z0-9.-]/g, '');
  return domain || 'localhost';
}

function expectCode(reply: { code: number }, allowed: number[], step: string): void {
  if (!allowed.includes(reply.code)) {
    throw new Error(`SMTP ${step} rejected with status ${reply.code}`);
  }
}

function connectSocket(host: string, port: number, useSsl: boolean, timeoutMs: number): Promise<net.Socket | tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (err: Error | null, sock?: net.Socket | tls.TLSSocket) => {
      if (done) return;
      done = true;
      if (err) {
        if (sock) sock.destroy();
        reject(err);
      } else {
        resolve(sock!);
      }
    };
    const socket = useSsl
      ? tls.connect({
          host,
          port,
          rejectUnauthorized: true,
          ...(net.isIP(host) === 0 ? { servername: host } : {}),
        })
      : net.connect({ host, port });

    socket.setTimeout(timeoutMs, () => finish(new Error('SMTP connection timed out'), socket));
    socket.once('error', (err) => finish(err, socket));
    socket.once(useSsl ? 'secureConnect' : 'connect', () => finish(null, socket));
  });
}

function upgradeStartTls(socket: net.Socket, host: string, timeoutMs: number): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    let done = false;
    const tlsSocket = tls.connect({
      socket,
      rejectUnauthorized: true,
      ...(net.isIP(host) === 0 ? { servername: host } : {}),
    });
    const finish = (err: Error | null) => {
      if (done) return;
      done = true;
      if (err) {
        tlsSocket.destroy();
        reject(err);
      } else {
        resolve(tlsSocket);
      }
    };
    tlsSocket.setTimeout(timeoutMs, () => finish(new Error('SMTP STARTTLS timed out')));
    tlsSocket.once('error', (err) => finish(err));
    tlsSocket.once('secureConnect', () => finish(null));
  });
}

/**
 * Minimal, strict SMTP client (RFC 5321 / 3207 / 5322) using Node built-ins only.
 * Verifies TLS certificates by default, refuses to downgrade STARTTLS, refuses AUTH without TLS,
 * dot-stuffs DATA bodies, and never includes credentials in errors.
 */
export async function sendSmtpMail(config: SmtpConfig, msg: EmailMessage): Promise<void> {
  validateSmtpConfig({ ...config, to: msg.to, sender: msg.from });
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const serialized = serializeRfc5322(msg);
  const ehloHost = ehloDomainFor(msg.from);

  const state: { socket: net.Socket | tls.TLSSocket | null; reader: SmtpLineReader | null } = {
    socket: null,
    reader: null,
  };
  let deadline: NodeJS.Timeout | null = null;

  const deadlinePromise = new Promise<never>((_resolve, reject) => {
    deadline = setTimeout(() => {
      state.socket?.destroy();
      reject(new Error('SMTP transaction timed out'));
    }, timeoutMs);
    deadline.unref();
  });

  let completed = false;
  const run = async (): Promise<void> => {
    state.socket = await connectSocket(config.host, config.port, config.security === 'ssl', timeoutMs);
    state.reader = new SmtpLineReader(state.socket);

    expectCode(await state.reader.readReply(), [220], 'greeting');
    await writeRaw(state.socket, `EHLO ${ehloHost}\r\n`);
    let ehlo = await state.reader.readReply();
    expectCode(ehlo, [250], 'EHLO');

    if (config.security === 'starttls') {
      const supportsStartTls = ehlo.lines.some((l) => /^250[ -]STARTTLS(?:\s|$)/i.test(l));
      if (!supportsStartTls) {
        throw new Error('SMTP server does not advertise STARTTLS (refusing to downgrade)');
      }
      await writeRaw(state.socket, 'STARTTLS\r\n');
      expectCode(await state.reader.readReply(), [220], 'STARTTLS');
      state.reader.detach();
      const plain = state.socket as net.Socket;
      plain.setTimeout(0);
      plain.removeAllListeners('timeout');
      plain.on('error', () => undefined); // prevent unhandled error during destroy if upgrade fails
      const upgraded = await upgradeStartTls(plain, config.host, timeoutMs);
      state.socket = upgraded;
      state.reader = new SmtpLineReader(state.socket);
      await writeRaw(state.socket, `EHLO ${ehloHost}\r\n`);
      ehlo = await state.reader.readReply();
      expectCode(ehlo, [250], 'EHLO after STARTTLS');
    }

    if (config.username) {
      const authLine = ehlo.lines.find((l) => /^250[ -]AUTH\s+/i.test(l)) ?? '';
      const mechanisms = authLine.toUpperCase().split(/\s+/);
      if (mechanisms.includes('PLAIN')) {
        const token = Buffer.from(`\0${config.username}\0${config.password ?? ''}`, 'utf8').toString('base64');
        await writeRaw(state.socket, `AUTH PLAIN ${token}\r\n`);
        expectCode(await state.reader.readReply(), [235], 'AUTH PLAIN');
      } else if (mechanisms.includes('LOGIN')) {
        await writeRaw(state.socket, 'AUTH LOGIN\r\n');
        expectCode(await state.reader.readReply(), [334], 'AUTH LOGIN');
        await writeRaw(state.socket, `${Buffer.from(config.username, 'utf8').toString('base64')}\r\n`);
        expectCode(await state.reader.readReply(), [334], 'AUTH LOGIN username');
        await writeRaw(state.socket, `${Buffer.from(config.password ?? '', 'utf8').toString('base64')}\r\n`);
        expectCode(await state.reader.readReply(), [235], 'AUTH LOGIN password');
      } else {
        throw new Error('SMTP server does not advertise supported AUTH mechanism (PLAIN or LOGIN)');
      }
    }

    await writeRaw(state.socket, `MAIL FROM:<${msg.from}>\r\n`);
    expectCode(await state.reader.readReply(), [250], 'MAIL FROM');

    for (const rcpt of msg.to) {
      await writeRaw(state.socket, `RCPT TO:<${rcpt}>\r\n`);
      expectCode(await state.reader.readReply(), [250, 251], 'RCPT TO');
    }

    await writeRaw(state.socket, 'DATA\r\n');
    expectCode(await state.reader.readReply(), [354], 'DATA');
    await writeRaw(state.socket, serialized);
    expectCode(await state.reader.readReply(), [250], 'message body');
    completed = true;

    await writeRaw(state.socket, 'QUIT\r\n').catch(() => undefined);
    await state.reader.readReply().catch(() => undefined);
  };

  try {
    await Promise.race([run(), deadlinePromise]);
  } finally {
    if (deadline) clearTimeout(deadline);
    state.reader?.detach();
    if (state.socket) {
      const s = state.socket as net.Socket;
      s.on('error', () => undefined);
      if (completed) s.end();
      else s.destroy();
    }
  }
}

interface Delivery {
  event: KeyChangeEvent;
  to: string[];
  attempts: number;
  nextAt: number;
}

/**
 * Non-blocking, bounded, retrying mailer for key-change alerts.
 * - Registry owner addresses (`config.to`) always receive an envelope for every key change.
 * - Verified previous card contacts (`event.notifyContactEmail`) receive a separate envelope
 *   (so registry owner addresses are never leaked in `To:`), protected by a per-recipient rate limit.
 */
export function createKeyChangeMailer(opts: KeyChangeMailerOptions): KeyChangeMailer {
  validateSmtpConfig(opts);
  const ownerRecipients = uniqueEmails(opts.to);
  const send = opts.send ?? ((msg: EmailMessage) => sendSmtpMail(opts, msg));
  const retryBaseMs = opts.retryBaseMs ?? RETRY_BASE_MS_DEFAULT;
  const maxRetries = opts.maxRetries ?? MAX_RETRIES_DEFAULT;
  const maxQueue = opts.maxQueue ?? MAX_QUEUE_DEFAULT;
  const now = opts.now ?? (() => Date.now() / 1000);
  const contactLimit = rateLimiter(opts.contactLimitPerHour ?? CONTACT_LIMIT_PER_HOUR_DEFAULT, 3600);

  const queue: Delivery[] = [];
  let running = false;
  let timer: NodeJS.Timeout | null = null;
  let stopped = false;
  let lastError: string | null = null;
  let droppedCount = 0;
  let drainWaiters: Array<() => void> = [];

  const resolveDrainIfIdle = () => {
    if (running || queue.length > 0) return;
    const waiters = drainWaiters;
    drainWaiters = [];
    for (const w of waiters) w();
  };

  const schedulePump = (delayMs: number) => {
    if (stopped || timer) return;
    timer = setTimeout(() => {
      timer = null;
      pump();
    }, Math.max(0, delayMs));
    timer.unref();
  };

  const sanitizeError = (err: unknown): string => {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    const stripped = msg.replace(CONTROL_RE, ' ');
    return stripped.length > 300 ? stripped.slice(0, 300) : stripped;
  };

  const pump = () => {
    if (stopped || running) return;
    if (queue.length === 0) {
      resolveDrainIfIdle();
      return;
    }

    const currentMs = Date.now();
    queue.sort((a, b) => a.nextAt - b.nextAt);
    const item = queue[0]!;
    if (item.nextAt > currentMs) {
      schedulePump(item.nextAt - currentMs);
      return;
    }

    queue.shift();
    running = true;
    const msg = formatKeyChangeEmail(item.event, opts.sender, item.to);
    Promise.resolve()
      .then(() => send(msg))
      .then(() => {
        lastError = null;
      })
      .catch((err: unknown) => {
        const clean = sanitizeError(err);
        lastError = clean;
        opts.onError?.(clean, item.event);
        if (item.attempts < maxRetries && !stopped) {
          const delay = retryBaseMs * Math.pow(4, item.attempts);
          queue.push({ ...item, attempts: item.attempts + 1, nextAt: Date.now() + delay });
        }
      })
      .finally(() => {
        running = false;
        if (queue.length === 0 || stopped) {
          resolveDrainIfIdle();
        } else {
          const next = Math.min(...queue.map((d) => d.nextAt)) - Date.now();
          schedulePump(next);
        }
      });
  };

  const enqueue = (event: KeyChangeEvent, to: string[]) => {
    if (stopped || to.length === 0) return;
    if (queue.length >= maxQueue) {
      droppedCount++;
      const clean = 'Key-change alert queue is full';
      lastError = clean;
      opts.onError?.(clean, event);
      return;
    }
    queue.push({ event, to, attempts: 0, nextAt: Date.now() });
  };

  return {
    notify(event: KeyChangeEvent): void {
      if (ownerRecipients.length > 0) {
        enqueue(event, ownerRecipients);
      }
      const contact = event.notifyContactEmail;
      if (contact && isValidEmail(contact)) {
        const lower = contact.toLowerCase();
        const alreadyOwner = ownerRecipients.some((addr) => addr.toLowerCase() === lower);
        if (!alreadyOwner && contactLimit(lower, now())) {
          enqueue(event, [contact]);
        }
      }
      pump();
    },
    drain(): Promise<void> {
      if (!running && queue.length === 0) return Promise.resolve();
      return new Promise((resolve) => {
        drainWaiters.push(resolve);
      });
    },
    stop(): void {
      stopped = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      resolveDrainIfIdle();
    },
    get lastError() { return lastError; },
    get droppedCount() { return droppedCount; },
    get pendingCount() { return queue.length + (running ? 1 : 0); },
  };
}
