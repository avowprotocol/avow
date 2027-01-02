/** The two registry calls the gateway makes: register an intent for a verify code, and publish the log head. */
export interface RegistryClient {
  registerIntent(jws: string): Promise<{ code: string; verify_url: string; expires_at: number }>;
  postLogHead(jws: string): Promise<{ seq: number; hash: string }>;
}

export class RegistryError extends Error {
  constructor(message: string, readonly status: number | null, readonly code?: string) { super(message); }
}

export function registryClient(baseUrl: string, opts: { timeoutMs?: number; fetch?: typeof fetch } = {}): RegistryClient {
  const doFetch = opts.fetch ?? fetch;
  const base = baseUrl.replace(/\/$/, '');
  const post = async (path: string, body: unknown) => {
    let res: Response;
    try {
      res = await doFetch(`${base}${path}`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
        redirect: 'error', signal: AbortSignal.timeout(opts.timeoutMs ?? 1000),
      });
    } catch (e) {
      throw new RegistryError(`registry not reachable: ${(e as Error).message}`, null);
    }
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) throw new RegistryError(`registry answered ${res.status}: ${String(data.error ?? '')} ${String(data.detail ?? '')}`.trim(), res.status, data.error as string | undefined);
    return data;
  };
  return {
    async registerIntent(jws) {
      const d = await post('/api/v1/intents', { jws });
      if (typeof d.code !== 'string' || !/^\d{6}$/.test(d.code)) throw new RegistryError('registry answered without a code', 200);
      return { code: d.code, verify_url: String(d.verify_url ?? `${base}/v/${d.code}`), expires_at: Number(d.expires_at) };
    },
    async postLogHead(jws) {
      const d = await post('/api/v1/log-heads', { jws });
      return { seq: Number(d.seq), hash: String(d.hash) };
    },
  };
}
