# The vault

Inspired by [Blood](https://github.com/anomalyco/blood), where a function declares what it may touch. Here, each part of an app declares which data it may lock or open.

## Use

```ts
// vault.ts
import { defineVault } from "lwecrypt/vault"

export const vault = defineVault({
  medical: { lock: ["signup", "lab"], open: ["doctor"] },
  invoices: { lock: ["checkout"], open: ["accounting"] },
})
```

```sh
npx lwecrypt table vault.ts   # who can lock and open what
npx lwecrypt keys vault.ts keys-1
```

Each part gets **only its own** key file. Load it from a secret store or a file. A keyring can be 10 kB or more, which is too big for some hosts' environment variables.

```ts
// In the signup program
const keys = vault.use("signup", process.env.LWECRYPT_KEYRING)
const box = keys.lock("medical", "patient 42", "Allergic to penicillin")
keys.open("medical", "patient 42", box) // TypeScript error, and refused while running

// In the doctor program
const { data, from, former } = vault.use("doctor", process.env.LWECRYPT_KEYRING).open("medical", "patient 42", box)
data.toString() // "Allergic to penicillin"
from // "signup": proven by its signature
former // false: signed with a key that's still in use
```

## Change the rules

Edit `vault.ts`, then make a new folder from the complete current one:

```sh
npx lwecrypt keys vault.ts keys-2 keys-1
```

- **New reader:** can open old and new data.
- **Removed reader:** new data gets a new key they don't have. They can still open **old** data if they kept their key file and can get the data. To stop that, open the old data and lock it again.
- Give every part its new file at the same time. A program with an old file keeps locking with the old key.
- **Removed writer:** what it locked still opens, but with `former: true`.
- Removing a kind of data is refused unless you add `--forget <data>`.

## After a hack

If signup was hacked, give it new keys:

```sh
npx lwecrypt keys vault.ts keys-3 keys-2 --renew signup
```

New records are signed with the new key. Everything signed with the stolen key, before or after the hack, opens with `former: true`. **Treat those records as possibly fake.** Renewing a reader, such as doctor, also gives new data a new key.

## What is enforced, and by what

| Rule | Enforced by |
|---|---|
| A part can't open data it isn't allowed to | The maths: it never gets the key |
| A part can't create data it isn't allowed to, or pretend to be another part | The maths: every record is signed, and the reader checks it |
| A record can't be moved to another person | The maths, if the program asks for the right person |

## Limits

- **Separate programs only.** If all parts run in one server, a hacker there gets every key.
- **A hacked signup page still sees new data** as people type it. The vault protects what was already saved.
- **A hacked part can still create fakes as itself.** `from` shows which part to distrust.
- **Whoever makes the keys has them all.** Do it on a safe computer. If every reader of some data loses their key file, that data is gone, so keep a safe backup.
- **Old records can be put back.** Someone who controls the database can replace a patient's record with an older one for the same patient.
- Each record grows by about 8.6 kB.
- It has the limits of lwecrypt itself: experimental, and not reviewed by an independent expert.
