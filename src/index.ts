import { argon2, createCipheriv, createDecipheriv, hkdfSync, randomBytes, timingSafeEqual } from "node:crypto"
import { promisify } from "node:util"
import { CIPHERTEXT, PUBLIC_KEY, SEED, decaps, encaps, publicKeyOf } from "./kem.ts"

export class LwecryptError extends Error {
  override name = "LwecryptError"
}

const SALT = 32, COMMITMENT = 32, TAG = 16
const PUBLIC = "lwe2-public-", SECRET = "lwe2-secret-", BOX = "lwe2-box-", LOCKED = "lwe2-locked-"

/** Make a key pair. Share the public key. Never share or log the secret key. */
export function createKeys(): { publicKey: string; secretKey: string } {
  const seed = randomBytes(SEED)
  return { publicKey: write(PUBLIC, publicKeyOf(seed)), secretKey: write(SECRET, seed) }
}

/**
 * Encrypt for the owner of `publicKey`. It doesn't prove who sent it.
 * `context` (such as "invoice 42") isn't secret, and must be the same to open.
 */
export function seal(data: string | Uint8Array, publicKey: string, context = ""): string {
  const key = read(PUBLIC, publicKey)
  if (key?.length !== PUBLIC_KEY) throw new LwecryptError("Invalid public key")
  const plain = bytes(data), extra = bytes(context)
  let shared
  try { shared = encaps(key) } catch { throw new LwecryptError("Invalid public key") }
  return write(BOX, encrypt(BOX, shared.secret, shared.ciphertext, plain, extra))
}

/** Decrypt with the secret key. Every failure gives the same error, so attackers learn nothing from it. */
export function open(box: string, secretKey: string, context = ""): Buffer {
  const seed = read(SECRET, secretKey)
  if (seed?.length !== SEED) throw new LwecryptError("Invalid secret key")
  const extra = bytes(context)
  return attempt(() => {
    const data = read(BOX, box)!
    return decrypt(BOX, decaps(seed, data.subarray(0, CIPHERTEXT)), data, CIPHERTEXT, extra)
  })
}

/** Encrypt with a password. Uses 256 MB of memory per call to slow down guessing. */
export async function sealWithPassword(data: string | Uint8Array, password: string, context = ""): Promise<string> {
  // Copied now, because the caller could change its data while the password is being stretched.
  const secret = checkPassword(password, 15), plain = Buffer.from(bytes(data)), extra = bytes(context), salt = randomBytes(SALT)
  return write(LOCKED, encrypt(LOCKED, await stretch(secret, salt, 262_144), salt, plain, extra))
}

export async function openWithPassword(box: string, password: string, context = ""): Promise<Buffer> {
  const secret = checkPassword(password, 0), extra = bytes(context), data = read(LOCKED, box)
  if (!data || data.length < SALT + COMMITMENT + TAG) throw new LwecryptError("Cannot open")
  const key = await stretch(secret, data.subarray(0, SALT), 262_144)
  return attempt(() => decrypt(LOCKED, key, data, SALT, extra))
}

const LOGIN = "$argon2id$v=19$m=65536,t=3,p=4$"

/** Turn a login password into something safe to store. It can be checked, never read back. */
export async function hashPassword(password: string): Promise<string> {
  const secret = checkPassword(password, 8), salt = randomBytes(16)
  return LOGIN + unpadded(salt) + "$" + unpadded(await stretch(secret, salt, 65_536))
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  // The cost is fixed, so a tampered hash can't make the server use endless memory.
  const parts = stored.startsWith(LOGIN) ? stored.slice(LOGIN.length).split("$") : []
  const [salt, hash] = parts.map(part => Buffer.from(part, "base64"))
  if (parts.length !== 2 || salt?.length !== 16 || hash?.length !== 32) throw new LwecryptError("Invalid password hash")
  if (!password.isWellFormed()) return false
  return timingSafeEqual(await stretch(bytes(password.normalize("NFC")), salt, 65_536), hash)
}

function derive(kind: string, secret: Uint8Array, salt: Uint8Array, context: Uint8Array) {
  const out = Buffer.from(hkdfSync("sha512", secret, salt, Buffer.concat([Buffer.from(kind), context]), 32 + 12 + COMMITMENT))
  return { key: out.subarray(0, 32), nonce: out.subarray(32, 44), commitment: out.subarray(44) }
}

// `opening` is random for every message, so the key and nonce are never used twice.
function encrypt(kind: string, secret: Uint8Array, opening: Uint8Array, plain: Uint8Array, context: Uint8Array): Buffer {
  const { key, nonce, commitment } = derive(kind, secret, opening, context)
  const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG })
  return Buffer.concat([opening, commitment, cipher.update(plain), cipher.final(), cipher.getAuthTag()])
}

function decrypt(kind: string, secret: Uint8Array, data: Buffer, start: number, context: Uint8Array): Buffer {
  if (data.length < start + COMMITMENT + TAG) throw new Error()
  const { key, nonce, commitment } = derive(kind, secret, data.subarray(0, start), context)
  // AES-GCM alone lets one message open under several keys. The commitment stops that.
  if (!timingSafeEqual(commitment, data.subarray(start, start + COMMITMENT))) throw new Error()
  const decipher = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG }).setAuthTag(data.subarray(-TAG))
  return Buffer.concat([decipher.update(data.subarray(start + COMMITMENT, -TAG)), decipher.final()])
}

function attempt(work: () => Buffer): Buffer {
  try { return work() } catch { throw new LwecryptError("Cannot open") }
}

const argon = promisify(argon2)
const stretch = (password: Uint8Array, salt: Uint8Array, memory: number): Promise<Buffer> =>
  argon("argon2id", { message: password, nonce: salt, parallelism: 4, tagLength: 32, memory, passes: 3 })

function checkPassword(password: string, minimum: number): Buffer {
  const text = password.normalize("NFC") // The same letters can be typed in different ways.
  if ([...text].length < minimum) throw new LwecryptError(`Use a password of at least ${minimum} characters`)
  return bytes(text)
}

function bytes(data: string | Uint8Array): Buffer {
  if (typeof data !== "string") return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
  if (!data.isWellFormed()) throw new LwecryptError("Invalid text")
  return Buffer.from(data)
}

const unpadded = (data: Buffer) => data.toString("base64").replaceAll("=", "")
const write = (kind: string, data: Buffer) => kind + data.toString("base64url")

function read(kind: string, text: string): Buffer | undefined {
  if (!text.startsWith(kind)) return
  const data = Buffer.from(text.slice(kind.length), "base64url")
  return write(kind, data) === text ? data : undefined // Only one valid spelling.
}
