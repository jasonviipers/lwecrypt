# The vault

Inspired by [Blood](https://github.com/anomalyco/blood), where a function declares what it may touch. Here, each part of an app declares which data it may lock or open.

## Use

```ts
// vault.ts
import { defineVault } from "lwecrypt/vault"

export const vault = defineVault({
  medical: { lock: ["signup"], open: ["doctor"] },
  invoices: { lock: ["checkout"], open: ["accounting"] },
})
```

```sh
npx lwecrypt table vault.ts   # who can lock and open what
npx lwecrypt keys vault.ts keys-1
```

Each part gets **only its own** key file, for example as a secret setting:

```ts
// In the signup program
const keys = vault.use("signup", process.env.LWECRYPT_KEYRING)
const box = keys.lock("medical", "patient 42", "Allergic to penicillin")
keys.open("medical", "patient 42", box) // TypeScript error, and refused while running

// In the doctor program
vault.use("doctor", process.env.LWECRYPT_KEYRING).open("medical", "patient 42", box)
```

## Change the rules

Edit `vault.ts`, then make a new folder from the complete current one:

```sh
npx lwecrypt keys vault.ts keys-2 keys-1
```

- **New reader:** can open old and new data.
- **Removed reader:** new data gets a new key they don't have. They can still open **old** data if they kept their key file and can get the data. To stop that, open the old data and lock it again.
- Give every part its new file at the same time. A program with an old file keeps locking with the old key.
- Removing a kind of data is refused unless you add `--forget <data>`.

## What is enforced, and by what

| Rule | Enforced by |
|---|---|
| A part can't open data it isn't allowed to | The maths: it never gets the key |
| A record can't be moved to another person | The maths, if the program asks for the right person |
| A part can't lock data it isn't allowed to | Only the code. Lock keys are public keys, so a hacker who has one can create fake records |

## Limits

- **Separate programs only.** If all parts run in one server, a hacker there gets every key.
- **A hacked signup page still sees new data** as people type it. The vault protects what was already saved.
- **Whoever makes the keys has them all.** Do it on a safe computer. If every reader of some data loses their key file, that data is gone, so keep a safe backup.
- It has the limits of lwecrypt itself: experimental, and not reviewed by an independent expert.
