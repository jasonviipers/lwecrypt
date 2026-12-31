import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"
import { createKeys, hashPassword, LwecryptError, open, openWithPassword, seal, sealWithPassword, verifyPassword } from "../src/index.ts"
import { decaps, encaps, publicKeyOf } from "../src/kem.ts"

const vectors: Record<"seed" | "publicKey" | "ciphertext" | "secret", string>[] = JSON.parse(readFileSync(new URL("vectors.json", import.meta.url), "utf8"))
const hex = (text: string) => Buffer.from(text, "hex")
const refused = { name: "LwecryptError", message: "Cannot open" }
const PASSWORD = "correct horse battery staple"
const change = (text: string, prefix: string, at: number, bit = 1) => {
  const data = Buffer.from(text.slice(prefix.length), "base64url")
  data[at < 0 ? data.length + at : at]! ^= bit
  return prefix + data.toString("base64url")
}

test("matches the 10 published MLKEM1024-P384 test vectors", () => {
  assert.equal(vectors.length, 10)
  for (const v of vectors) {
    assert.equal(publicKeyOf(hex(v.seed)).toString("hex"), v.publicKey)
    assert.equal(decaps(hex(v.seed), hex(v.ciphertext)).toString("hex"), v.secret)
  }
})

test("both sides agree on the secret, 200 times", () => {
  for (let i = 0; i < 200; i++) {
    const seed = crypto.getRandomValues(new Uint8Array(32)), sent = encaps(publicKeyOf(seed))
    assert.deepEqual(decaps(seed, sent.ciphertext), sent.secret)
  }
})

test("seals and opens text, bytes, nothing and 5 MB", () => {
  const { publicKey, secretKey } = createKeys()
  for (const data of ["Bonjour 👋", "", new Uint8Array([0, 255, 1]), Buffer.alloc(5_000_000, 7)])
    assert.deepEqual(open(seal(data, publicKey), secretKey), Buffer.from(data as Uint8Array))
  assert.deepEqual(open(seal(new Uint8Array([9, 1, 2, 9]).subarray(1, 3), publicKey), secretKey), Buffer.from([1, 2]))
})

test("the same message never looks the same twice", () => {
  const { publicKey } = createKeys()
  assert.equal(new Set(Array.from({ length: 100 }, () => seal("same", publicKey))).size, 100)
})

test("changing any single byte is refused", () => {
  const { publicKey, secretKey } = createKeys(), box = seal("pay 10 EUR", publicKey)
  const size = Buffer.from(box.slice(9), "base64url").length
  assert.equal(size, 1665 + 32 + 10 + 16)
  for (let at = 0; at < size; at++) assert.throws(() => open(change(box, "lwe2-box-", at, 1 << (at % 8)), secretKey), refused)
})

test("cut, extended, swapped and misspelled boxes are refused", () => {
  const { publicKey, secretKey } = createKeys(), box = seal("hello", publicKey), other = seal("hello", publicKey)
  const data = Buffer.from(box.slice(9), "base64url")
  for (let size = 0; size < data.length; size += 7) assert.throws(() => open("lwe2-box-" + data.subarray(0, size).toString("base64url"), secretKey), refused)
  const mixed = Buffer.concat([data.subarray(0, 1665), Buffer.from(other.slice(9), "base64url").subarray(1665)])
  for (const bad of ["", "lwe2-box-", box + "A", box + "=", box + "\n", ` ${box}`, box.replace("box", "locked"), "lwe2-box-" + mixed.toString("base64url")])
    assert.throws(() => open(bad, secretKey), refused)
})

test("the wrong key or the wrong context is refused", () => {
  const { publicKey, secretKey } = createKeys(), box = seal("hello", publicKey, "invoice 42")
  assert.equal(open(box, secretKey, "invoice 42").toString(), "hello")
  assert.throws(() => open(box, secretKey, "invoice 43"), refused)
  assert.throws(() => open(box, secretKey), refused)
  assert.throws(() => open(box, createKeys().secretKey, "invoice 42"), refused)
})

test("broken public keys are refused", () => {
  const { publicKey, secretKey } = createKeys(), raw = Buffer.from(publicKey.slice(12), "base64url")
  const offCurve = change(publicKey, "lwe2-public-", -1)
  const infinity = Buffer.from(raw).fill(0, 1568)
  const outOfRange = Buffer.from(raw).fill(255, 0, 1536) // ML-KEM numbers must be below 3329
  const write = (data: Buffer) => "lwe2-public-" + data.toString("base64url")
  for (const bad of [offCurve, write(infinity), write(outOfRange), write(raw.subarray(1)), secretKey, ""])
    assert.throws(() => seal("x", bad), { name: "LwecryptError", message: "Invalid public key" })
  assert.throws(() => open(seal("x", publicKey), publicKey), LwecryptError)
})

test("password sealing opens only with the right password and context", async () => {
  const box = await sealWithPassword("secret", PASSWORD, "backup")
  assert.equal((await openWithPassword(box, PASSWORD, "backup")).toString(), "secret")
  const again = await sealWithPassword("secret", PASSWORD, "backup")
  assert.notEqual(again.slice(0, 50), box.slice(0, 50)) // A fresh salt every time.
  await assert.rejects(openWithPassword(box, PASSWORD + "!", "backup"), refused)
  await assert.rejects(openWithPassword(box, PASSWORD), refused)
  for (const at of [0, 32, 64, -1]) await assert.rejects(openWithPassword(change(box, "lwe2-locked-", at), PASSWORD, "backup"), refused)
  await assert.rejects(openWithPassword("lwe2-locked-AAAA", PASSWORD), refused)
  await assert.rejects(sealWithPassword("secret", "too short"), LwecryptError)
})

test("changing the data while it's being sealed doesn't change the box", async () => {
  const data = Buffer.from("original"), sealing = sealWithPassword(data, PASSWORD)
  data.fill(0)
  assert.equal((await openWithPassword(await sealing, PASSWORD)).toString(), "original")
})

test("the same password typed on another keyboard opens the box", async () => {
  const typed = "e\u0301".repeat(15), box = await sealWithPassword("secret", typed)
  assert.equal((await openWithPassword(box, typed.normalize("NFC"))).toString(), "secret")
  await assert.rejects(sealWithPassword("secret", "e\u0301".repeat(14)), LwecryptError) // 14 letters, 28 units
  await assert.rejects(openWithPassword(box, "short"), refused)
})

test("login passwords", async () => {
  const stored = await hashPassword("caf\u00e9 au lait")
  assert.match(stored, /^\$argon2id\$v=19\$m=65536,t=3,p=4\$[\w+/]{22}\$[\w+/]{43}$/)
  assert.notEqual(stored, await hashPassword("caf\u00e9 au lait"))
  assert.equal(await verifyPassword("cafe\u0301 au lait", stored), true) // Same text typed on another keyboard.
  assert.equal(await verifyPassword("cafe au lait", stored), false)
  assert.equal(await verifyPassword("", stored), false)
  for (const bad of ["", stored.replace("m=65536", "m=9999999"), stored.slice(0, -5), stored + "$x"]) await assert.rejects(verifyPassword("x", bad), LwecryptError)
  await assert.rejects(hashPassword("short"), LwecryptError)
})

test("text that can't be encoded is refused instead of silently changed", () => {
  assert.throws(() => seal("\ud800", createKeys().publicKey), LwecryptError)
})

test("objects that imitate text or bytes are refused", async () => {
  const { publicKey, secretKey } = createKeys(), named = { name: "LwecryptError" }
  const fakes: any[] = [{ buffer: "Hello" }, { buffer: { type: "Buffer", data: [1] } }, ["Hello"], 5, null, new Uint16Array(2)]
  for (const fake of fakes) {
    assert.throws(() => seal(fake, publicKey), named)
    assert.throws(() => seal("Hello", publicKey, fake), named)
    assert.throws(() => open(fake, secretKey), refused)
    await assert.rejects(hashPassword(fake), named)
    await assert.rejects(sealWithPassword("Hello", fake), named)
  }
  assert.equal(await verifyPassword({} as any, await hashPassword("password")), false)
})

test("the longest context works, and a longer one gives a clear error", () => {
  const { publicKey, secretKey } = createKeys()
  assert.equal(open(seal("Hello", publicKey, "c".repeat(1000)), secretKey, "c".repeat(1000)).toString(), "Hello")
  assert.throws(() => seal("Hello", publicKey, "c".repeat(1100)), { name: "LwecryptError", message: /too long/ })
})
