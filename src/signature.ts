// MLDSA87-Ed448-SHAKE256 from draft-ietf-lamps-pq-composite-sigs-19.
// Two unrelated maths problems (lattices and elliptic curves): a forger must break both.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto"

export const SECRET_KEY = 32 + 57
export const PUBLIC_KEY = 2592 + 57
export const SIGNATURE = 4627 + 114
const LABEL = Buffer.from("COMPSIG-MLDSA87-Ed448-SHAKE256")

function secretKeys(key: Buffer) {
  return {
    lattice: createPrivateKey({ key: key.subarray(0, 32), format: "raw-seed", asymmetricKeyType: "ml-dsa-87" }),
    curve: createPrivateKey({ key: key.subarray(32), format: "raw-private", asymmetricKeyType: "ed448" }),
  }
}

export function publicKeyOf(key: Buffer): Buffer {
  const { lattice, curve } = secretKeys(key)
  return Buffer.concat([lattice, curve].map(part => createPublicKey(part).export({ format: "raw-public" })))
}

function statement(message: Uint8Array, context: Uint8Array): Buffer {
  const hash = createHash("shake256", { outputLength: 64 }).update(message).digest()
  return Buffer.concat([Buffer.from("CompositeAlgorithmSignatures2025"), LABEL, Buffer.from([context.length]), context, hash])
}

export function signWith(key: Buffer, message: Uint8Array, context: Uint8Array): Buffer {
  const { lattice, curve } = secretKeys(key), text = statement(message, context)
  return Buffer.concat([sign(null, text, { key: lattice, context: LABEL }), sign(null, text, curve)])
}

export function verifyWith(key: Buffer, message: Uint8Array, signature: Buffer, context: Uint8Array): boolean {
  if (signature.length !== SIGNATURE) return false
  const lattice = createPublicKey({ key: key.subarray(0, 2592), format: "raw-public", asymmetricKeyType: "ml-dsa-87" })
  const curve = createPublicKey({ key: key.subarray(2592), format: "raw-public", asymmetricKeyType: "ed448" })
  const text = statement(message, context)
  return verify(null, text, { key: lattice, context: LABEL }, signature.subarray(0, 4627)) && verify(null, text, curve, signature.subarray(4627))
}
