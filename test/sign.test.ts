import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"
import { LwecryptError, createSigningKeys, sign, verify, verifyKeyOf } from "../src/sign.ts"
import { publicKeyOf, signWith, verifyWith } from "../src/signature.ts"

const published: Record<string, string> = JSON.parse(readFileSync(new URL("signature-vectors.json", import.meta.url), "utf8"))
const vector = (name: string) => Buffer.from(published[name]!, "base64")
const none = Buffer.alloc(0)
const flip = (data: Buffer, at: number) => { const copy = Buffer.from(data); copy[at]! ^= 1 << (at % 8); return copy }

test("matches the published MLDSA87-Ed448-SHAKE256 test vectors", () => {
  const message = vector("message"), context = vector("context"), key = vector("publicKey"), secret = vector("secretKey")
  assert.deepEqual(publicKeyOf(secret), key)
  assert.equal(verifyWith(key, message, vector("signature"), none), true)
  assert.equal(verifyWith(key, message, vector("signatureWithContext"), context), true)
  assert.equal(verifyWith(key, message, vector("signatureWithContext"), none), false)
  // Ed448 always gives the same signature, so our half must equal the published one.
  assert.deepEqual(signWith(secret, message, none).subarray(4627), vector("signature").subarray(4627))
  assert.deepEqual(signWith(secret, message, context).subarray(4627), vector("signatureWithContext").subarray(4627))
})

test("signs and verifies text, bytes, nothing and 5 MB", () => {
  const { signKey, verifyKey } = createSigningKeys()
  assert.equal(verifyKeyOf(signKey), verifyKey)
  for (const data of ["Bonjour 👋", "", new Uint8Array([0, 255]), Buffer.alloc(5_000_000, 7)]) assert.equal(verify(data, sign(data, signKey, "order"), verifyKey, "order"), true)
})

test("other data, another context or another key is refused", () => {
  const { signKey, verifyKey } = createSigningKeys(), proof = sign("pay 10 EUR", signKey, "order 1")
  assert.equal(verify("pay 99 EUR", proof, verifyKey, "order 1"), false)
  assert.equal(verify("pay 10 EUR", proof, verifyKey, "order 2"), false)
  assert.equal(verify("pay 10 EUR", proof, verifyKey), false)
  assert.equal(verify("pay 10 EUR", proof, createSigningKeys().verifyKey, "order 1"), false)
})

test("breaking only one of the two signatures is not enough", () => {
  const one = createSigningKeys(), two = createSigningKeys(), raw = (key: string) => Buffer.from(key.slice(key.lastIndexOf("-", 12) + 1), "base64url")
  const victim = raw(one.verifyKey), message = Buffer.from("x"), good = signWith(raw(one.signKey), message, none), bad = signWith(raw(two.signKey), message, none)
  assert.equal(verifyWith(victim, message, good, none), true)
  assert.equal(verifyWith(victim, message, Buffer.concat([good.subarray(0, 4627), bad.subarray(4627)]), none), false)
  assert.equal(verifyWith(victim, message, Buffer.concat([bad.subarray(0, 4627), good.subarray(4627)]), none), false)
})

test("changing any single byte of a signature is refused", () => {
  const key = publicKeyOf(Buffer.alloc(89, 3)), message = Buffer.from("x"), proof = signWith(Buffer.alloc(89, 3), message, none)
  assert.equal(verifyWith(key, message, proof, none), true)
  for (let at = 0; at < proof.length; at++) assert.equal(verifyWith(key, message, flip(proof, at), none), false)
  assert.equal(verifyWith(key, message, proof.subarray(1), none), false)
  assert.equal(verifyWith(key, message, Buffer.concat([proof, none, Buffer.alloc(1)]), none), false)
})

test("broken signatures, keys and contexts are refused", () => {
  const { signKey, verifyKey } = createSigningKeys(), proof = sign("x", signKey)
  for (const bad of ["", "lwe2-signature-", proof + "A", proof + "=", ` ${proof}`, proof.slice(0, -4), verifyKey]) assert.equal(verify("x", bad, verifyKey), false)
  for (const bad of ["", signKey, verifyKey.slice(0, -4)]) assert.throws(() => verify("x", proof, bad), { name: "LwecryptError", message: "Invalid verify key" })
  for (const bad of ["", verifyKey, signKey.slice(0, -4)]) assert.throws(() => sign("x", bad), { name: "LwecryptError", message: "Invalid sign key" })
  assert.equal(verify("x", sign("x", signKey, "a".repeat(255)), verifyKey, "a".repeat(255)), true)
  assert.throws(() => sign("x", signKey, "a".repeat(256)), LwecryptError)
  assert.throws(() => sign("\ud800", signKey), LwecryptError)
})

test("an object that imitates the signed text is refused", () => {
  const { signKey, verifyKey } = createSigningKeys(), proof = sign("Pay 10 EUR", signKey, "order 7"), named = { name: "LwecryptError" }
  const fakes: any[] = [{ buffer: "Pay 10 EUR", amount: 9999 }, JSON.parse(JSON.stringify({ buffer: Buffer.from("Pay 10 EUR") })), ["Pay 10 EUR"]]
  for (const fake of fakes) assert.throws(() => verify(fake, proof, verifyKey, "order 7"), named)
  assert.throws(() => verify("Pay 10 EUR", proof, verifyKey, { buffer: "order 7" } as any), named)
  for (const fake of [null, {}, 5] as any[]) assert.equal(verify("Pay 10 EUR", fake, verifyKey, "order 7"), false)
})
