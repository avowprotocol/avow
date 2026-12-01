import { randomInt } from 'node:crypto';
/** A random 6-digit verify code (100000–999999), easy to say aloud on a call. */
export const newCode = (): string => String(randomInt(100000, 1000000));
/** "482913" → "482 913" for display and speech. */
export const spacedCode = (code: string): string => `${code.slice(0, 3)} ${code.slice(3)}`;
