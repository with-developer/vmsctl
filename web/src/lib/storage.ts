// The visitor's choices the dashboard remembers in the browser (localStorage), under the vmsctl name. Before v1.0.0 they were kept
// under the old name (hostlint.*): the first read moves such a value to its new key, so nobody loses a choice on upgrade.

/** The remembered choices: stored as `vmsctl.<name>`. */
export type Choice = "theme" | "lang" | "profile";

const key = (name: Choice) => `vmsctl.${name}`;
const oldKey = (name: Choice) => `hostlint.${name}`;

/** The browser's storage, or null when there is none or it cannot be used (some private windows throw on access). */
function local(): Storage | null {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

/** The remembered choice, or null. Moves a value kept under the old name to the new key, and removes the old key. */
export function recall(name: Choice, store: Storage | null = local()): string | null {
  if (!store) return null;
  let value: string | null = null;
  try {
    value = store.getItem(key(name));
  } catch {
    return null; // storage unavailable: nothing is remembered
  }
  try {
    const old = store.getItem(oldKey(name));
    if (old !== null) {
      if (value === null) {
        store.setItem(key(name), old);
        value = old;
      }
      store.removeItem(oldKey(name));
    }
  } catch {
    // Not moved (full or read-only storage): the old key stays for the next visit, and its value still counts now.
    try {
      value ??= store.getItem(oldKey(name));
    } catch {
      // nothing more to read
    }
  }
  return value;
}

/** Remembers a choice; does nothing when the storage cannot be used. */
export function remember(name: Choice, value: string, store: Storage | null = local()): void {
  try {
    store?.setItem(key(name), value);
  } catch {
    // not remembered
  }
}
