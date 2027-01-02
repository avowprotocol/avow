/** Input hygiene (design §12): text from the platform is shown on the verify page and written into receipts. */

export const MAX_TEXT = 280;

/** Strips control characters (keeps nothing but printable text and spaces), collapses whitespace, caps length. */
export function cleanText(v: unknown, max = MAX_TEXT): string | undefined {
  if (typeof v !== 'string') return undefined;
  const s = v.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ').replace(/\s+/g, ' ').trim();
  return s ? s.slice(0, max) : undefined;
}

/** "482913" → "4 8 2, 9 1 3": digits read one by one, in two groups of three (design §6.1). */
export function spokenCode(code: string): string {
  const d = code.replace(/\D/g, '').split('');
  return `${d.slice(0, 3).join(' ')}, ${d.slice(3).join(' ')}`;
}

/** Fills `{code}` in each language's template. No code → no lines (the agent says nothing about a code). */
export function sayLines(templates: Record<string, string>, code: string | null): Record<string, string> {
  if (!code) return {};
  const out: Record<string, string> = {};
  for (const [lang, t] of Object.entries(templates)) out[lang] = t.split('{code}').join(spokenCode(code));
  return out;
}

export const E164 = /^\+[1-9]\d{6,14}$/;

/** An email address as the gateway handles it: trimmed, lower case. Null when it is not a plain address. */
export function normalEmail(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim().toLowerCase();
  return s.length <= 254 && /^[a-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(s) ? s : null;
}

/**
 * Canonical message text for body_hash (messaging design §5): line ends as "\n", trailing white space at the end
 * removed. Senders and receivers hash exactly this, as UTF-8.
 */
export function canonicalText(text: string): string {
  return text.replace(/\r\n?/g, '\n').replace(/\s+$/u, '');
}

/** Fills `{url}` and `{code}` in each language's verify line. No code → no lines. */
export function verifyLines(templates: Record<string, string>, code: string | null, url: string | null): Record<string, string> {
  if (!code || !url) return {};
  const out: Record<string, string> = {};
  for (const [lang, t] of Object.entries(templates)) out[lang] = t.split('{url}').join(url).split('{code}').join(code);
  return out;
}

/** The usual carrier opt-out words (CTIA list plus OPTOUT / REVOKE). English counts in every language. */
const STOP_WORDS_EN = ['STOP', 'STOPALL', 'STOP ALL', 'UNSUBSCRIBE', 'CANCEL', 'END', 'QUIT', 'OPTOUT', 'OPT OUT', 'OPT-OUT', 'REVOKE'];
const fold = (s: string) => s.normalize('NFKC').replace(/^[\s\p{P}\p{S}]+|[\s\p{P}\p{S}]+$/gu, '').replace(/\s+/g, ' ').toLocaleUpperCase();
const STOP_EN = new Set(STOP_WORDS_EN.map(fold));

/**
 * True when an inbound reply is an opt-out: the whole reply is a stop word, ignoring case, spaces and punctuation
 * around it ("stop", "STOP!", " Unsubscribe."). "Please stop calling me at 5" is not matched: such replies go to a
 * person. `extra` holds the operator's reviewed words per language (messages.stop_words); no Tamil or Hindi words
 * are built in, because we are not sure which ones people use.
 */
export function isStopKeyword(text: unknown, language?: string, extra: Record<string, string[]> = {}): boolean {
  if (typeof text !== 'string' || text.length > 100) return false;
  const t = fold(text);
  if (!t) return false;
  if (STOP_EN.has(t)) return true;
  const lang = (language ?? '').toLowerCase().split('-')[0]!;
  const words = [...(extra[lang] ?? []), ...(extra['*'] ?? [])];
  return words.some((w) => fold(w) === t);
}
