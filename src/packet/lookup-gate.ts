/** Ignores an older search that returns after a newer one has started. */
export function createLookupGate() {
  let current = 0;
  return {
    start(): number {
      current += 1;
      return current;
    },
    isCurrent(token: number): boolean {
      return token === current;
    },
  };
}
