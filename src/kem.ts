// MLKEM1024-P384 from draft-irtf-cfrg-concrete-hybrid-kems-04.
// Two unrelated maths problems (lattices and elliptic curves): an attacker must break both.
import { createECDH, createHash, createPrivateKey, createPublicKey, decapsulate, encapsulate, type ECDH } from "node:crypto"

export const SEED = 32
export const PUBLIC_KEY = 1568 + 97
export const CIPHERTEXT = 1568 + 97
const LABEL = "MLKEM1024-P384"
const lattice = "ml-kem-1024"

function expand(seed: Uint8Array) {
  const bytes = createHash("shake256", { outputLength: 64 + 48 }).update(seed).digest()
  const curve = createECDH("secp384r1")
  curve.setPrivateKey(bytes.subarray(64)) // Refuses 0 and anything above the curve order (chance below 2^-192).
  return { pq: createPrivateKey({ key: bytes.subarray(0, 64), format: "raw-seed", asymmetricKeyType: lattice }), curve }
}

export function publicKeyOf(seed: Uint8Array): Buffer {
  const { pq, curve } = expand(seed)
  return Buffer.concat([createPublicKey(pq).export({ format: "raw-public" }), curve.getPublicKey()])
}

function combine(pq: Uint8Array, curve: ECDH, theirs: Uint8Array, sent: Uint8Array, receiver: Uint8Array): Buffer {
  return createHash("sha3-256").update(pq).update(curve.computeSecret(theirs)).update(sent).update(receiver).update(LABEL).digest()
}

export function encaps(publicKey: Uint8Array): { secret: Buffer; ciphertext: Buffer } {
  const receiver = publicKey.subarray(1568)
  const pq = encapsulate(createPublicKey({ key: Buffer.from(publicKey.subarray(0, 1568)), format: "raw-public", asymmetricKeyType: lattice }))
  const curve = createECDH("secp384r1")
  const sent = curve.generateKeys()
  return { secret: combine(pq.sharedKey, curve, receiver, sent, receiver), ciphertext: Buffer.concat([pq.ciphertext, sent]) }
}

export function decaps(seed: Uint8Array, ciphertext: Uint8Array): Buffer {
  const { pq, curve } = expand(seed)
  const sent = ciphertext.subarray(1568)
  return combine(decapsulate(pq, ciphertext.subarray(0, 1568)), curve, sent, sent, curve.getPublicKey())
}
