import { LwecryptError, createKeys, open, seal } from "./index.ts"
import { publicKeyOf } from "./kem.ts"

/** For each kind of data: which parts of the app can lock it, and which can open it. */
export type Rules = Record<string, { lock: readonly string[]; open: readonly string[] }>
type Parts<R extends Rules> = R[keyof R]["lock" | "open"][number]
type Kinds<R extends Rules, P, Action extends "lock" | "open"> = { [K in keyof R]: P extends R[K][Action][number] ? K : never }[keyof R] & string

/** One part's keys. `lock` holds public keys. `open` holds secret keys, newest first. `parts` names the whole set. */
type Keyring = { part: string; parts: string[]; lock: Record<string, string>; open: Record<string, string[]> }
export type Keyrings = Map<string, string>

const RING = "lwe2-keyring-"
const NAME = /^[a-z][a-z0-9-]*$/
const sorted = (names: Iterable<string>) => [...new Set(names)].sort()

export function defineVault<const R extends Rules>(input: R) {
  // Copied, so nobody can change the rules later.
  const rules = new Map(Object.entries(input).map(([kind, rule]) => [kind, { lock: sorted(rule.lock), open: sorted(rule.open) }]))
  const parts = sorted([...rules.values()].flatMap(rule => [...rule.lock, ...rule.open]))
  for (const name of [...rules.keys(), ...parts]) if (!NAME.test(name)) throw new LwecryptError(`Invalid name "${name}": use a-z, 0-9 and -`)
  for (const [kind, rule] of rules) if (!rule.open.length) throw new LwecryptError(`Nobody could open "${kind}"`)
  const allowed = (part: string, action: "lock" | "open") => [...rules].filter(([, rule]) => rule[action].includes(part)).map(([kind]) => kind).sort()

  return {
    /**
     * Make one keyring per part. Give each part only its own.
     * Pass all the current keyrings to keep reading old data after the rules change.
     * When a part loses `open`, that data gets a new key.
     */
    makeKeyrings(current: Iterable<string> = [], forget: readonly string[] = []): Keyrings {
      const old = [...current].map(parse)
      // A missing keyring could hide that a part lost its access, and the data would keep its old key.
      if (old.some(ring => ring.parts.join() !== sorted(old.map(other => other.part)).join()) || new Set(old.map(ring => ring.part)).size !== old.length)
        throw new LwecryptError(`Give the complete set of current keyrings: ${sorted(old.flatMap(ring => ring.parts)).join(", ")}`)
      const known = sorted(old.flatMap(ring => [...Object.keys(ring.lock), ...Object.keys(ring.open)]))
      for (const kind of known) if (!rules.has(kind) && !forget.includes(kind)) throw new LwecryptError(`"${kind}" is gone from the rules, so its data could never be opened. Forget it explicitly if that's intended`)
      const keys = new Map<string, { publicKey: string; secrets: string[] }>()
      for (const [kind, rule] of rules) {
        const owners = old.filter(ring => Object.hasOwn(ring.open, kind))
        const [first] = owners
        const isNew = !known.includes(kind)
        if (!isNew && !first) throw new LwecryptError(`No keyring that opens "${kind}" was given`)
        const publicKey = first && publicOf(first.open[kind]![0]!)
        // These only differ when keyrings from different times were mixed.
        if (owners.some(ring => ring.open[kind]!.join() !== first!.open[kind]!.join()) || old.some(ring => Object.hasOwn(ring.lock, kind) && ring.lock[kind] !== publicKey))
          throw new LwecryptError(`The keyrings for "${kind}" don't match each other`)
        if (first && publicKey && owners.every(ring => rule.open.includes(ring.part))) keys.set(kind, { publicKey, secrets: first.open[kind]! })
        else {
          const fresh = createKeys()
          keys.set(kind, { publicKey: fresh.publicKey, secrets: [fresh.secretKey, ...first?.open[kind] ?? []] })
        }
      }
      return new Map(parts.map(part => [part, write({
        part,
        parts,
        lock: Object.fromEntries(allowed(part, "lock").map(kind => [kind, keys.get(kind)!.publicKey])),
        open: Object.fromEntries(allowed(part, "open").map(kind => [kind, keys.get(kind)!.secrets])),
      })]))
    },

    /** Start using the vault as one part. Refuses a keyring that holds more, or less, than the rules say. */
    use<P extends Parts<R>>(part: P, keyring: string | undefined) {
      const ring = parse(keyring ?? "")
      if (ring.part !== part) throw new LwecryptError(`This keyring belongs to "${ring.part}", not "${part}"`)
      for (const action of ["lock", "open"] as const)
        if (sorted(Object.keys(ring[action])).join() !== allowed(part, action).join()) throw new LwecryptError(`The keyring of "${part}" doesn't match the rules. Make new keyrings`)
      const locks = new Map(Object.entries(ring.lock)), opens = new Map(Object.entries(ring.open))
      return {
        /** `about` says whose data it is, such as "patient 42". It isn't secret, and is needed to open. */
        lock(kind: Kinds<R, P, "lock">, about: string, data: string | Uint8Array): string {
          const key = locks.get(kind)
          if (!key) throw new LwecryptError(`"${part}" can't lock "${kind}"`)
          return seal(data, key, label(kind, about))
        },
        open(kind: Kinds<R, P, "open">, about: string, box: string): Buffer {
          const keys = opens.get(kind)
          if (!keys) throw new LwecryptError(`"${part}" can't open "${kind}"`)
          const context = label(kind, about)
          for (const key of keys) try { return open(box, key, context) } catch { /* It may be locked with an older key. */ }
          throw new LwecryptError("Cannot open")
        },
      }
    },

    /** The permissions as text, for a person to review. */
    table(): string {
      const rows = [["DATA", "CAN LOCK", "CAN OPEN (AND SO ALSO LOCK)"], ...[...rules].sort(([a], [b]) => a < b ? -1 : 1).map(([kind, rule]) => [kind, rule.lock.join(", ") || "-", rule.open.join(", ")])]
      const width = [0, 1].map(column => Math.max(...rows.map(row => row[column]!.length)))
      return rows.map(row => `${row[0]!.padEnd(width[0]!)}  ${row[1]!.padEnd(width[1]!)}  ${row[2]}`).join("\n")
    },
  }
}

function label(kind: string, about: string): string {
  if (!about) throw new LwecryptError("Say whose data this is")
  return `vault/${kind}/${about}` // `kind` can't contain "/", so two labels never look the same.
}

const publicOf = (secretKey: string) => "lwe2-public-" + publicKeyOf(Buffer.from(secretKey.slice("lwe2-secret-".length), "base64url")).toString("base64url")
const write = (ring: Keyring) => RING + Buffer.from(JSON.stringify(ring)).toString("base64url")

function parse(text: string): Keyring {
  const strings = (value: unknown): value is string[] => Array.isArray(value) && value.length > 0 && value.every(item => typeof item === "string")
  const record = (value: unknown) => typeof value === "object" && value !== null && !Array.isArray(value)
  try {
    if (!text.startsWith(RING)) throw 0
    const ring = JSON.parse(Buffer.from(text.slice(RING.length), "base64url").toString()) as Keyring
    if (typeof ring.part === "string" && strings(ring.parts) && record(ring.lock) && record(ring.open) && Object.values(ring.lock).every(key => typeof key === "string") && Object.values(ring.open).every(strings)) return ring
  } catch { /* Never repeat the content: it may hold secret keys. */ }
  throw new LwecryptError("Missing or invalid keyring")
}
