import { createHash } from "node:crypto"
import { LwecryptError, bytes, read, text as encoded, write } from "./common.ts"
import { createKeys, open, seal } from "./index.ts"
import { publicKeyOf } from "./kem.ts"
import { createSigningKeys, sign, verify, verifyKeyOf } from "./sign.ts"
import { SIGNATURE } from "./signature.ts"

/** For each kind of data: which parts of the app can lock it, and which can open it. */
export type Rules = Record<string, { lock: readonly string[]; open: readonly string[] }>
type Parts<R extends Rules> = R[keyof R]["lock" | "open"][number]
type Kinds<R extends Rules, P, Action extends "lock" | "open"> = { [K in keyof R]: P extends R[K][Action][number] ? K : never }[keyof R] & string

export type Opened = {
  data: Buffer
  /** The part that locked it, proven by its signature. */
  from: string
  /** True if it was signed with a key that has since been removed or renewed. If that part was hacked, it could be a fake. */
  former: boolean
}

type Signer = { part: string; key: string; former: boolean }
/** One part's keys. `parts` names the whole set. */
type Keyring = {
  part: string
  parts: string[]
  sign: string // Empty for a part that locks nothing.
  lock: Record<string, string> // Public keys
  open: Record<string, { keys: string[]; signers: Signer[] }> // Secret keys, newest first, and who may have locked it
}
export type Keyrings = Map<string, string>
export type Changes = {
  /** Kinds of data that may disappear, with the keys to open them. */
  forget?: readonly string[]
  /** Parts that were hacked or lost their keys: they get new ones for everything. */
  renew?: readonly string[]
}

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
     * When a part loses `open` or is renewed, the data it could open gets a new key.
     */
    makeKeyrings(current: Iterable<string> = [], { forget = [], renew = [] }: Changes = {}): Keyrings {
      const old = [...current].map(parse)
      // A missing keyring could hide that a part lost its access, and the data would keep its old key.
      if (old.some(ring => ring.parts.join() !== sorted(old.map(other => other.part)).join()) || new Set(old.map(ring => ring.part)).size !== old.length)
        throw new LwecryptError(`Give the complete set of current keyrings: ${sorted(old.flatMap(ring => ring.parts)).join(", ")}`)
      for (const part of renew) if (!old.some(ring => ring.part === part)) throw new LwecryptError(`There is no "${part}" to renew`)
      const known = sorted(old.flatMap(ring => [...Object.keys(ring.lock), ...Object.keys(ring.open)]))
      for (const kind of known) if (!rules.has(kind) && !forget.includes(kind)) throw new LwecryptError(`"${kind}" is gone from the rules, so its data could never be opened. Forget it explicitly if that's intended`)

      const signing = new Map(parts.filter(part => allowed(part, "lock").length).map(part => {
        const signKey = renew.includes(part) ? "" : old.find(ring => ring.part === part)?.sign
        return [part, signKey ? { signKey, verifyKey: verifyKeyOf(signKey) } : createSigningKeys()]
      }))
      const made = new Map<string, { publicKey: string; opener: Keyring["open"][string] }>()
      for (const [kind, rule] of rules) {
        const owners = old.filter(ring => Object.hasOwn(ring.open, kind)), before = owners[0]?.open[kind]
        if (known.includes(kind) && !before) throw new LwecryptError(`No keyring that opens "${kind}" was given`)
        const oldKey = before && publicOf(before.keys[0]!)
        // These only differ when keyrings from different times were mixed.
        const mixed = owners.some(ring => JSON.stringify(ring.open[kind]) !== JSON.stringify(before))
          || old.some(ring => Object.hasOwn(ring.lock, kind) && (ring.lock[kind] !== oldKey || !before!.signers.some(signer => !signer.former && signer.key === verifyKeyOf(ring.sign))))
        if (mixed) throw new LwecryptError(`The keyrings for "${kind}" don't match each other`)

        const keep = before && oldKey && owners.every(ring => rule.open.includes(ring.part) && !renew.includes(ring.part))
        const fresh = keep ? undefined : createKeys()
        const signers = rule.lock.map(part => ({ part, key: signing.get(part)!.verifyKey, former: false }))
        for (const signer of before?.signers ?? []) if (!signers.some(now => now.key === signer.key)) signers.push({ ...signer, former: true })
        made.set(kind, { publicKey: fresh?.publicKey ?? oldKey!, opener: { keys: [...fresh ? [fresh.secretKey] : [], ...before?.keys ?? []], signers } })
      }
      return new Map(parts.map(part => [part, encode({
        part,
        parts,
        sign: signing.get(part)?.signKey ?? "",
        lock: Object.fromEntries(allowed(part, "lock").map(kind => [kind, made.get(kind)!.publicKey])),
        open: Object.fromEntries(allowed(part, "open").map(kind => [kind, made.get(kind)!.opener])),
      })]))
    },

    /** Start using the vault as one part. Refuses a keyring that holds more, or less, than the rules say. */
    use<P extends Parts<R>>(part: P, keyring: string | undefined) {
      const ring = parse(keyring ?? "")
      if (ring.part !== part) throw new LwecryptError(`This keyring belongs to "${ring.part}", not "${part}"`)
      const fits = (["lock", "open"] as const).every(action => sorted(Object.keys(ring[action])).join() === allowed(part, action).join())
        && !!ring.sign === allowed(part, "lock").length > 0
        && Object.entries(ring.open).every(([kind, { signers }]) => sorted(signers.filter(signer => !signer.former).map(signer => signer.part)).join() === rules.get(kind)!.lock.join())
      if (!fits) throw new LwecryptError(`The keyring of "${part}" doesn't match the rules. Make new keyrings`)
      const locks = new Map(Object.entries(ring.lock)), opens = new Map(Object.entries(ring.open)), signKey = ring.sign
      return {
        /** Sign and lock. `about` says whose data it is, such as "patient 42". It isn't secret, and is needed to open. */
        lock(kind: Kinds<R, P, "lock">, about: string, data: string | Uint8Array): string {
          const key = locks.get(kind)
          if (!key) throw new LwecryptError(`"${part}" can't lock "${kind}"`)
          const plain = bytes(data), context = label(kind, about)
          const proof = read(PROOF, sign(statement(context, plain), signKey, SIGNED))!
          return seal(Buffer.concat([proof, plain]), key, context)
        },
        /** Open, and check which part locked it. Refuses data from any part that was never allowed to lock it. */
        open(kind: Kinds<R, P, "open">, about: string, box: string): Opened {
          const opener = opens.get(kind)
          if (!opener) throw new LwecryptError(`"${part}" can't open "${kind}"`)
          const context = label(kind, about)
          for (const key of opener.keys) {
            let content
            try { content = open(box, key, context) } catch { continue } // It may be locked with an older key.
            const proof = write(PROOF, content.subarray(0, SIGNATURE)), data = content.subarray(SIGNATURE), signed = statement(context, data)
            const signer = opener.signers.find(signer => verify(signed, proof, signer.key, SIGNED))
            if (signer) return { data, from: signer.part, former: signer.former }
          }
          throw new LwecryptError("Cannot open")
        },
      }
    },

    /** The permissions as text, for a person to review. */
    table(): string {
      const rows = [["DATA", "CAN LOCK", "CAN OPEN"], ...[...rules].sort(([a], [b]) => a < b ? -1 : 1).map(([kind, rule]) => [kind, rule.lock.join(", ") || "-", rule.open.join(", ")])]
      const width = [0, 1].map(column => Math.max(...rows.map(row => row[column]!.length)))
      return rows.map(row => `${row[0]!.padEnd(width[0]!)}  ${row[1]!.padEnd(width[1]!)}  ${row[2]}`).join("\n")
    },
  }
}

const SIGNED = "lwecrypt/vault", PROOF = "lwe2-signature-"
// The label has a fixed size once hashed, so it can't be confused with the data after it.
const statement = (context: string, data: Buffer) => Buffer.concat([createHash("sha512").update(context).digest(), data])

function label(kind: string, about: string): string {
  if (typeof about !== "string" || !about) throw new LwecryptError("Say whose data this is")
  encoded(about) // Refuses broken text.
  return `vault/${kind}/${about}` // `kind` can't contain "/", so two labels never look the same.
}

const publicOf = (secretKey: string) => write("lwe2-public-", publicKeyOf(read("lwe2-secret-", secretKey)!))
const encode = (ring: Keyring) => write(RING, Buffer.from(JSON.stringify(ring)))

function parse(text: string): Keyring {
  const string = (value: unknown) => typeof value === "string"
  const list = (value: unknown): value is unknown[] => Array.isArray(value)
  const record = (value: unknown): value is Record<string, any> => typeof value === "object" && value !== null && !Array.isArray(value)
  const signer = (value: unknown) => record(value) && string(value.part) && string(value.key) && typeof value.former === "boolean"
  const opener = (value: unknown) => record(value) && list(value.keys) && value.keys.length > 0 && value.keys.every(string) && list(value.signers) && value.signers.every(signer)
  try {
    const ring: unknown = JSON.parse(read(RING, text.trim())!.toString())
    if (record(ring) && string(ring.part) && string(ring.sign) && list(ring.parts) && ring.parts.every(string)
      && record(ring.lock) && Object.values(ring.lock).every(string) && record(ring.open) && Object.values(ring.open).every(opener)) return ring as Keyring
  } catch { /* Never repeat the content: it may hold secret keys. */ }
  throw new LwecryptError("Missing or invalid keyring")
}
