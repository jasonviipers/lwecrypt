import { randomBytes } from "node:crypto"
import { LwecryptError, bytes, read, text, write } from "./common.ts"
import { PUBLIC_KEY, SECRET_KEY, publicKeyOf, signWith, verifyWith } from "./signature.ts"

export { LwecryptError }
const VERIFY = "lwe2-verify-", SIGN = "lwe2-sign-", SIGNATURE = "lwe2-signature-"

/** Make a signing pair. Share the verify key. Never share or log the sign key. */
export function createSigningKeys(): { verifyKey: string; signKey: string } {
  const key = randomBytes(SECRET_KEY)
  return { verifyKey: write(VERIFY, publicKeyOf(key)), signKey: write(SIGN, key) }
}

/** The verify key that belongs to a sign key. */
export const verifyKeyOf = (signKey: string): string => write(VERIFY, publicKeyOf(secret(signKey)))

/** Prove that the owner of `signKey` wrote `data`. The data itself stays readable. `context` must be the same to verify. */
export function sign(data: string | Uint8Array, signKey: string, context = ""): string {
  return write(SIGNATURE, signWith(secret(signKey), bytes(data), label(context)))
}

/** True only if the owner of `verifyKey` signed exactly this data and context. */
export function verify(data: string | Uint8Array, signature: string, verifyKey: string, context = ""): boolean {
  const key = read(VERIFY, verifyKey), proof = read(SIGNATURE, signature)
  if (key?.length !== PUBLIC_KEY) throw new LwecryptError("Invalid verify key")
  return proof ? verifyWith(key, bytes(data), proof, label(context)) : false
}

function secret(signKey: string): Buffer {
  const key = read(SIGN, signKey)
  if (key?.length !== SECRET_KEY) throw new LwecryptError("Invalid sign key")
  return key
}

function label(context: string): Buffer {
  const data = text(context)
  if (data.length > 255) throw new LwecryptError("The context can hold at most 255 bytes")
  return data
}
