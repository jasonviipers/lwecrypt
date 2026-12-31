import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { inspect } from "node:util"
import { open, seal } from "../src/index.ts"
import { defineVault } from "../src/vault.ts"

const vault = defineVault({
  medical: { lock: ["signup"], open: ["doctor", "nurse"] },
  invoices: { lock: ["checkout"], open: ["accounting"] },
})
const withoutNurse = defineVault({
  medical: { lock: ["signup"], open: ["doctor"] },
  invoices: { lock: ["checkout"], open: ["accounting"] },
})
const decode = (ring: string) => JSON.parse(Buffer.from(ring.slice(13), "base64url").toString())
const encode = (ring: unknown) => "lwe2-keyring-" + Buffer.from(JSON.stringify(ring)).toString("base64url")
const refused = { name: "LwecryptError", message: "Cannot open" }

test("one part locks and only the allowed parts open", () => {
  const rings = vault.makeKeyrings()
  const box = vault.use("signup", rings.get("signup")).lock("medical", "patient 42", "penicillin")
  for (const part of ["doctor", "nurse"] as const) assert.equal(vault.use(part, rings.get(part)).open("medical", "patient 42", box).data.toString(), "penicillin")
})

test("a part that only locks never receives a secret key", () => {
  const rings = vault.makeKeyrings()
  for (const part of ["signup", "checkout"]) assert.equal(Buffer.from(rings.get(part)!.slice(13), "base64url").includes("lwe2-secret-"), false)
  assert.deepEqual(Object.keys(decode(rings.get("accounting")!).open), ["invoices"])
})

test("undeclared use is refused by TypeScript and while running", () => {
  const rings = vault.makeKeyrings(), signup = vault.use("signup", rings.get("signup")), doctor = vault.use("doctor", rings.get("doctor"))
  const box = signup.lock("medical", "patient 42", "x")
  // @ts-expect-error signup can't open
  assert.throws(() => signup.open("medical", "patient 42", box), /"signup" can't open "medical"/)
  // @ts-expect-error signup can't touch invoices
  assert.throws(() => signup.lock("invoices", "order 1", "x"), /can't lock/)
  // @ts-expect-error the rules don't let the doctor lock
  assert.throws(() => doctor.lock("medical", "patient 42", "x"), /can't lock/)
  // @ts-expect-error not a kind of data
  assert.throws(() => doctor.open("constructor", "patient 42", box), /can't open/)
  // @ts-expect-error not a part
  assert.throws(() => vault.use("intern", rings.get("doctor")), /belongs to/)
})

test("a record moved to another person or kind of data is refused", () => {
  const rings = vault.makeKeyrings(), doctor = vault.use("doctor", rings.get("doctor"))
  const box = vault.use("signup", rings.get("signup")).lock("medical", "patient 42", "x")
  const invoice = vault.use("checkout", rings.get("checkout")).lock("invoices", "patient 42", "x")
  assert.throws(() => doctor.open("medical", "patient 43", box), refused)
  assert.throws(() => doctor.open("medical", "patient 42", invoice), refused)
  assert.throws(() => doctor.open("medical", "", box), /whose data/)
})

test("a wrong, broken or too powerful keyring is refused", () => {
  const rings = vault.makeKeyrings(), signup = decode(rings.get("signup")!), doctor = decode(rings.get("doctor")!)
  assert.throws(() => vault.use("signup", rings.get("doctor")), /belongs to "doctor"/)
  for (const bad of [undefined, "", "lwe2-keyring-", "lwe2-keyring-e30", encode(null), encode({ ...signup, open: [] }), encode({ ...doctor, open: { medical: [] } }), encode({ ...doctor, open: { medical: { keys: [], signers: [] } } }), rings.get("signup") + "="])
    assert.throws(() => vault.use("signup", bad), /Missing or invalid keyring/)
  assert.throws(() => vault.use("signup", encode({ ...signup, open: doctor.open })), /doesn't match the rules/)
  assert.throws(() => vault.use("signup", encode({ ...signup, lock: {} })), /doesn't match the rules/)
})

test("printing or logging the vault never shows keys", () => {
  const rings = vault.makeKeyrings(), doctor = vault.use("doctor", rings.get("doctor"))
  assert.doesNotMatch(inspect(doctor, { depth: 9, showHidden: true }) + JSON.stringify(doctor), /lwe2-/)
  const damaged = rings.get("doctor")!.slice(0, -9)
  assert.throws(() => vault.use("doctor", damaged), error => !/lwe2-secret/.test(inspect(error)) && !inspect(error).includes(damaged.slice(0, 60)))
})

test("removing a reader gives new data a new key, and old data still opens", () => {
  const before = vault.makeKeyrings(), after = withoutNurse.makeKeyrings(before.values())
  const nurse = vault.use("nurse", before.get("nurse")), doctor = withoutNurse.use("doctor", after.get("doctor"))
  const old = vault.use("signup", before.get("signup")).lock("medical", "patient 42", "old")
  const fresh = withoutNurse.use("signup", after.get("signup")).lock("medical", "patient 42", "new")
  assert.equal(doctor.open("medical", "patient 42", old).data.toString(), "old")
  assert.equal(doctor.open("medical", "patient 42", fresh).data.toString(), "new")
  assert.throws(() => nurse.open("medical", "patient 42", fresh), refused)
  assert.equal(after.get("accounting") !== undefined && decode(after.get("accounting")!).open.invoices.keys[0], decode(before.get("accounting")!).open.invoices.keys[0])
  assert.equal(after.has("nurse"), false)
})

test("adding a reader keeps the keys", () => {
  const before = withoutNurse.makeKeyrings(), after = vault.makeKeyrings(before.values())
  const box = withoutNurse.use("signup", before.get("signup")).lock("medical", "patient 42", "x")
  assert.equal(vault.use("nurse", after.get("nurse")).open("medical", "patient 42", box).data.toString(), "x")
  assert.deepEqual([...vault.makeKeyrings(after.values())], [...after]) // Nothing changed, so nothing changes.
})

test("data nobody is listed to lock keeps its key", () => {
  const archive = defineVault({ archive: { lock: [], open: ["doctor"] } }), rings = archive.makeKeyrings()
  assert.deepEqual([...archive.makeKeyrings(rings.values())], [...rings])
})

test("changes that would lose data or hide a removed reader are refused", () => {
  const before = vault.makeKeyrings(), after = withoutNurse.makeKeyrings(before.values())
  const others = [...before].filter(([part]) => part !== "nurse").map(([, ring]) => ring)
  assert.throws(() => withoutNurse.makeKeyrings(others), /complete set.*nurse/)
  assert.throws(() => vault.makeKeyrings([...before.values(), before.get("doctor")!]), /complete set/)
  const mixed = new Map(after).set("signup", encode({ ...decode(before.get("signup")!), parts: decode(after.get("signup")!).parts }))
  assert.throws(() => withoutNurse.makeKeyrings(mixed.values()), /don't match each other/)
  const medicalOnly = defineVault({ medical: { lock: ["signup"], open: ["doctor", "nurse"] } })
  assert.throws(() => medicalOnly.makeKeyrings(before.values()), /"invoices" is gone/)
  assert.deepEqual([...medicalOnly.makeKeyrings(before.values(), { forget: ["invoices"] }).keys()], ["doctor", "nurse", "signup"])
})

test("bad rules are refused, and rules can't change later", () => {
  assert.throws(() => defineVault({ medical: { lock: ["signup"], open: [] } }), /Nobody could open/)
  for (const name of ["", "a/b", "../x", "A", "__proto__x"]) assert.throws(() => defineVault({ [name]: { lock: [], open: ["doctor"] } }), /Invalid name/)
  assert.throws(() => defineVault({ medical: { lock: ["../signup"], open: ["doctor"] } }), /Invalid name/)
  const readers = ["doctor"], fixed = defineVault({ medical: { lock: [], open: readers } })
  readers.push("intern")
  assert.deepEqual([...fixed.makeKeyrings().keys()], ["doctor"])
  assert.doesNotMatch(fixed.table(), /intern/)
})

test("only a part that may lock can create a record, even with every other key", () => {
  const rings = vault.makeKeyrings(), doctor = decode(rings.get("doctor")!), checkout = decode(rings.get("checkout")!), signup = decode(rings.get("signup")!)
  assert.equal(doctor.sign, "") // The doctor has nothing to sign with.
  const publicKey = signup.lock.medical, reader = vault.use("doctor", rings.get("doctor"))
  // Without a signature
  assert.throws(() => reader.open("medical", "patient 42", seal("fake", publicKey, "vault/medical/patient 42")), refused)
  // Signed by a part that may lock other data only
  const forged = encode({ ...signup, sign: checkout.sign })
  assert.throws(() => reader.open("medical", "patient 42", vault.use("signup", forged).lock("medical", "patient 42", "fake")), refused)
})

test("a signature can't be moved to another person, kind of data or content", () => {
  const rings = vault.makeKeyrings(), publicKey = decode(rings.get("signup")!).lock.medical, reader = vault.use("doctor", rings.get("doctor"))
  const box = vault.use("signup", rings.get("signup")).lock("medical", "patient 42", "healthy")
  const content = open(box, decode(rings.get("doctor")!).open.medical.keys[0], "vault/medical/patient 42")
  const again = (data: Uint8Array, about: string) => reader.open("medical", about, seal(data, publicKey, `vault/medical/${about}`))
  assert.equal(again(content, "patient 42").data.toString(), "healthy")
  assert.throws(() => again(content, "patient 43"), refused)
  assert.throws(() => again(Buffer.concat([content.subarray(0, 4741), Buffer.from("ill")]), "patient 42"), refused)
  assert.throws(() => again(content.subarray(0, 100), "patient 42"), refused)
})

test("open tells who locked it, and marks keys that were removed", () => {
  const two = defineVault({ medical: { lock: ["signup", "lab"], open: ["doctor"] } }), one = defineVault({ medical: { lock: ["lab"], open: ["doctor"] } })
  const before = two.makeKeyrings(), signup = two.use("signup", before.get("signup")), box = signup.lock("medical", "patient 42", "x")
  const { data: _, ...now } = two.use("doctor", before.get("doctor")).open("medical", "patient 42", box)
  assert.deepEqual(now, { from: "signup", former: false })
  const after = one.makeKeyrings(before.values()), doctor = one.use("doctor", after.get("doctor"))
  assert.equal(doctor.open("medical", "patient 42", box).former, true)
  assert.equal(doctor.open("medical", "patient 42", signup.lock("medical", "patient 42", "late")).former, true)
  assert.equal(doctor.open("medical", "patient 42", one.use("lab", after.get("lab")).lock("medical", "patient 42", "x")).former, false)
})

test("renewing a hacked part replaces its keys and keeps old data", () => {
  const before = vault.makeKeyrings(), after = vault.makeKeyrings(before.values(), { renew: ["signup", "nurse"] })
  const stolenSignup = vault.use("signup", before.get("signup")), stolenNurse = vault.use("nurse", before.get("nurse")), doctor = vault.use("doctor", after.get("doctor"))
  const old = stolenSignup.lock("medical", "patient 42", "old"), fresh = vault.use("signup", after.get("signup")).lock("medical", "patient 42", "new")
  assert.deepEqual([doctor.open("medical", "patient 42", old).former, doctor.open("medical", "patient 42", fresh).former], [true, false])
  assert.throws(() => stolenNurse.open("medical", "patient 42", fresh), refused)
  // Also without the vault's own checks: the stolen key itself must be useless for new data.
  const stolenKey = decode(before.get("nurse")!).open.medical.keys[0]
  assert.ok(open(old, stolenKey, "vault/medical/patient 42"))
  assert.throws(() => open(fresh, stolenKey, "vault/medical/patient 42"), refused)
  assert.equal(after.get("checkout"), before.get("checkout"))
  assert.throws(() => vault.makeKeyrings(before.values(), { renew: ["intern"] }), /no "intern" to renew/)
  // The next change must not bring the stolen key back.
  assert.equal(vault.use("doctor", vault.makeKeyrings(after.values()).get("doctor")).open("medical", "patient 42", old).former, true)
})

test("a keyring that hides or adds a signer is refused", () => {
  const rings = vault.makeKeyrings(), doctor = decode(rings.get("doctor")!), extra = { part: "intern", key: "", former: false }
  for (const signers of [[], [...doctor.open.medical.signers, extra]]) assert.throws(() => vault.use("doctor", encode({ ...doctor, open: { medical: { ...doctor.open.medical, signers } } })), /doesn't match the rules/)
  const signup = decode(rings.get("signup")!)
  assert.throws(() => vault.use("signup", encode({ ...signup, sign: "" })), /doesn't match the rules/)
})

test("the command shows the table, makes key files and never overwrites them", () => {
  const folder = mkdtempSync(join(tmpdir(), "lwecrypt-test-")), one = join(folder, "one"), two = join(folder, "two")
  const run = (...args: string[]) => spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8" })
  try {
    assert.match(run("table", "example/vault.ts").stdout, /^medical +lab, signup +doctor$/m)
    const made = run("keys", "example/vault.ts", one)
    assert.equal(made.status, 0, made.stderr)
    assert.doesNotMatch(made.stdout, /lwe2-/)
    assert.deepEqual(readdirSync(one).sort(), [".gitignore", "accounting.key", "checkout.key", "doctor.key", "lab.key", "signup.key"])
    const doctor = readFileSync(join(one, "doctor.key"), "utf8")
    assert.equal(run("keys", "example/vault.ts", one).status, 1)
    assert.equal(run("keys", "example/vault.ts", two, one).status, 0)
    assert.equal(readFileSync(join(two, "doctor.key"), "utf8"), doctor)
    rmSync(join(one, "signup.key"))
    assert.match(run("keys", "example/vault.ts", join(folder, "three"), one).stderr, /complete set/)
    writeFileSync(join(folder, "empty.ts"), "export {}")
    for (const bad of [[], ["table"], ["keys", "example/vault.ts"], ["table", join(folder, "empty.ts")], ["other", "example/vault.ts"]]) assert.equal(run(...bad).status, 1)
  } finally { rmSync(folder, { recursive: true }) }
})

test("a hacked signup page still can't read medical records", () => {
  const demo = spawnSync(process.execPath, ["example/demo.ts"], { encoding: "utf8" })
  assert.equal(demo.status, 0, demo.stderr)
  assert.equal(demo.stdout.match(/^blocked /gm)?.length, 5)
  assert.match(demo.stdout, /The doctor opens it: +"Allergic to penicillin", signed by signup/)
  assert.match(demo.stdout, /The attacker fakes a lab result: "Not allergic to anything", signed by signup/)
})

test("an object can't be used to say whose data it is", () => {
  const rings = vault.makeKeyrings(), signup = vault.use("signup", rings.get("signup"))
  for (const fake of [{ buffer: "patient 1" }, ["patient 1"], 1] as any[]) assert.throws(() => signup.lock("medical", fake, "x"), { name: "LwecryptError" })
})

test("the command refuses --renew or --forget without a name", () => {
  const folder = mkdtempSync(join(tmpdir(), "lwecrypt-test-")), one = join(folder, "one"), two = join(folder, "two")
  const run = (...args: string[]) => spawnSync(process.execPath, ["src/cli.ts", "keys", "example/vault.ts", ...args], { encoding: "utf8" })
  try {
    assert.equal(run(one).status, 0)
    for (const bad of [["--renew"], ["--forget"], ["--renew", "--forget", "x"], ["--renew=signup"], ["--other"]]) assert.equal(run(two, one, ...bad).status, 1, bad.join(" "))
    assert.deepEqual(readdirSync(folder), ["one"])
    assert.equal(run(two, one, "--renew", "signup").status, 0)
    assert.notEqual(readFileSync(join(two, "signup.key"), "utf8"), readFileSync(join(one, "signup.key"), "utf8"))
  } finally { rmSync(folder, { recursive: true }) }
})
