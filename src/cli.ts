#!/usr/bin/env node
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs"
import { join, resolve } from "node:path"
import { pathToFileURL } from "node:url"
import type { defineVault } from "./vault.ts"

const HELP = `lwecrypt table <vault file>
  Show who can lock and open what.
lwecrypt keys <vault file> <new folder> [current folder] [--renew <part>] [--forget <data>]
  Make one key file per part. Give the current folder to keep reading old data.
  Renew a part that was hacked or lost its keys. Forget data you no longer need to open.`

try {
  const args = process.argv.slice(2), changes = { renew: [] as string[], forget: [] as string[] }
  for (const name of ["renew", "forget"] as const)
    for (let at; (at = args.indexOf(`--${name}`)) >= 0;) {
      const [, value] = args.splice(at, 2)
      if (!value || value.startsWith("-")) throw new Error(`Say what to ${name}: --${name} <name>`) // Ignoring it would leave a hacked part's keys in use.
      changes[name].push(value)
    }
  if (args.some(arg => arg.startsWith("-"))) throw new Error(HELP)
  const [command, file, folder, current] = args
  if (!file || !(command === "table" && args.length === 2 || command === "keys" && folder && args.length <= 4)) throw new Error(HELP)
  const { vault } = await import(pathToFileURL(resolve(file)).href) as { vault?: ReturnType<typeof defineVault> }
  if (!vault) throw new Error(`${file} must export "vault"`)
  if (command === "keys") {
    const old = current ? readdirSync(current).filter(name => name.endsWith(".key")).map(name => readFileSync(join(current, name), "utf8")) : []
    if (current && !old.length) throw new Error(`No key files in ${current}`)
    const rings = vault.makeKeyrings(old, changes)
    mkdirSync(folder!, { mode: 0o700 }) // Fails if it exists, so keys are never overwritten.
    writeFileSync(join(folder!, ".gitignore"), "*\n")
    for (const [part, ring] of rings) writeFileSync(join(folder!, `${part}.key`), ring + "\n", { mode: 0o600, flag: "wx" })
    console.log(`Made ${rings.size} key files in ${folder}. Give each part only its own file, and keep a safe backup.\n`)
  }
  console.log(vault.table())
} catch (error) {
  console.error(error instanceof Error ? error.message : error)
  process.exitCode = 1
}
