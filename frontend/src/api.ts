/** Headers for state-changing requests: the per-launch session token injected by the local server. */
export function writeHeaders(): Record<string, string> {
  const token = document.querySelector('meta[name="stackparity-token"]')?.getAttribute("content") ?? "";
  return { "Content-Type": "application/json", "X-StackParity-Token": token };
}
