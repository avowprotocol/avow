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
