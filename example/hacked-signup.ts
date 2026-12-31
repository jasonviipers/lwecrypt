// The attacker controls the whole signup program: its code, memory, settings and the stolen record.
import { readFileSync } from "node:fs"
import { open } from "../src/index.ts"
import { vault } from "./vault.ts"

const [record = "", doctorFile = ""] = process.argv.slice(2)
const keyring = process.env.LWECRYPT_KEYRING!
const stolen = JSON.parse(Buffer.from(keyring.slice("lwe2-keyring-".length), "base64url").toString())
const about = "patient 42", context = `vault/medical/${about}`
const publicBytes = Buffer.from(stolen.lock.medical.slice("lwe2-public-".length), "base64url")

const attacks: Record<string, () => unknown> = {
  "Ask the vault to open it": () => (vault.use("signup", keyring) as any).open("medical", about, record),
  "Pretend to be the doctor": () => vault.use("doctor", keyring).open("medical", about, record),
  "Forge a doctor keyring": () => {
    const forged = { part: "doctor", parts: ["doctor"], sign: "", lock: {}, open: { medical: { keys: [stolen.lock.medical.replace("public", "secret")], signers: ["lab", "signup"].map(part => ({ part, key: "", former: false })) } } }
    return vault.use("doctor", "lwe2-keyring-" + Buffer.from(JSON.stringify(forged)).toString("base64url")).open("medical", about, record)
  },
  "Search the public key for the secret": () => {
    for (let at = 0; at + 32 <= publicBytes.length; at++) try { return open(record, "lwe2-secret-" + publicBytes.subarray(at, at + 32).toString("base64url"), context) } catch {}
    throw new Error("no 32 bytes of it open the record")
  },
  "Read the doctor's key file": () => readFileSync(doctorFile, "utf8"),
}
for (const [name, attack] of Object.entries(attacks)) {
  try { console.log(`OPENED   ${name}: ${attack()}`); process.exitCode = 1 }
  catch (error) { console.log(`blocked  ${name}: ${(error as Error).message.split(".")[0]}`) }
}
