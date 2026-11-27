/* Canvas code reads colours and fonts from the CSS tokens, never from hex in components.
   Call again after the theme changes. */
export function token(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(`--${name}`).trim();
}

export function tokens<K extends string>(names: readonly K[]): Record<K, string> {
  const style = getComputedStyle(document.documentElement);
  const out = {} as Record<K, string>;
  for (const name of names) out[name] = style.getPropertyValue(`--${name}`).trim();
  return out;
}
