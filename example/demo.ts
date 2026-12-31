// Runs each part as its own program, with only its own keyring and no access to other files.
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { vault } from "./vault.ts"

const root = resolve(import.meta.dirname, "..")
const rings = vault.makeKeyrings()
const folder = mkdtempSync(join(tmpdir(), "lwecrypt-demo-")), doctorFile = join(folder, "doctor.key")
writeFileSync(doctorFile, rings.get("doctor")!, { mode: 0o600 })

function run(file: string, part: string, ...args: string[]) {
  const result = spawnSync(process.execPath, ["--permission", `--allow-fs-read=${root}`, join(root, "example", file), ...args], { env: { LWECRYPT_KEYRING: rings.get(part)! }, encoding: "utf8" })
  if (result.stderr) console.error(result.stderr)
  if (result.status) process.exitCode = 1
  return result.stdout.trim()
}
try {
  console.log(vault.table())
  const record = run("signup.ts", "signup")
  console.log(`\nSignup saves a record: ${record.slice(0, 50)}...`)
  console.log(`\nSignup is hacked, and the attacker has the record:\n${run("hacked-signup.ts", "signup", record, doctorFile)}`)
  console.log(`\nThe doctor opens it:             ${run("doctor.ts", "doctor", record)}`)
  console.log(`The doctor opens a lab result:   ${run("doctor.ts", "doctor", run("lab.ts", "lab"))}`)
  console.log(`The attacker fakes a lab result: ${run("doctor.ts", "doctor", run("fake-lab.ts", "signup"))}`)
} finally { rmSync(folder, { recursive: true }) }
