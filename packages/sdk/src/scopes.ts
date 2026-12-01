const SCOPE_PATTERN = /^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*(?:\.\*|:[A-Za-z0-9._~\/-]+)?$/;

/** A scope is a dotted verb (§6.1): `message.send`, `data.read:patients`, `booking.*`. */
export function isValidScope(scope: string): boolean {
  return SCOPE_PATTERN.test(scope) && scope.includes('.');
}

/**
 * Does `granted` cover `requested`?
 * - exact match;
 * - `a.*` covers everything below `a.` (`a.b`, `a.b.c`, `a.b:res`, `a.b.*`);
 * - a scope without a resource covers all its resources (`data.read` covers `data.read:patients`).
 */
export function scopeCovers(granted: string, requested: string): boolean {
  if (granted === requested) return true;
  if (granted.endsWith('.*')) return requested.startsWith(granted.slice(0, -1));
  if (!granted.includes(':') && !granted.includes('*')) return requested.startsWith(`${granted}:`);
  return false;
}

export function scopeAllowed(granted: readonly string[], requested: string): boolean {
  return granted.some((g) => scopeCovers(g, requested));
}

/** Returns the scopes in `child` that no scope in `parent` covers. */
export function scopesNotCovered(child: readonly string[], parent: readonly string[]): string[] {
  return child.filter((s) => !scopeAllowed(parent, s));
}
