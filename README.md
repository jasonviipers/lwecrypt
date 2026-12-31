# lwecrypt

Encryption and signatures for Node.js, designed for attackers who have AI today and may have quantum computers later. No dependencies.

> **Experimental.** Nobody independent has reviewed this code. Don't protect real data with it yet.

```sh
npm install lwecrypt
```

Needs **Node.js 26 or later**. It doesn't work in browsers or Bun.

## Which part do I need?

| I want to | Import | Use |
|---|---|---|
| Send data only one person can read | `lwecrypt` | `seal`, `open` |
| Lock data with a password | `lwecrypt` | `sealWithPassword`, `openWithPassword` |
| Store login passwords | `lwecrypt` | `hashPassword`, `verifyPassword` |
| Prove who wrote something | `lwecrypt/sign` | `sign`, `verify` |
| Decide which part of my app can read what | `lwecrypt/vault` | `defineVault` |

## Lock and open

```ts
import { createKeys, seal, open } from "lwecrypt"

const { publicKey, secretKey } = createKeys() // Share publicKey. Keep secretKey secret.

const box = seal("Hello", publicKey, "invoice 42")
open(box, secretKey, "invoice 42").toString() // "Hello"
```

The third value is the **context**: it says what the message is about. It isn't secret, and `open` fails if it's different. That stops someone from swapping two messages.

## Passwords

```ts
import { hashPassword, verifyPassword, sealWithPassword, openWithPassword } from "lwecrypt"

const stored = await hashPassword("login password") // Save this, never the password
await verifyPassword("login password", stored) // true

const box = await sealWithPassword("Hello", "a long password you remember")
;(await openWithPassword(box, "a long password you remember")).toString() // "Hello"
```

## Sign

```ts
import { createSigningKeys, sign, verify } from "lwecrypt/sign"

const { verifyKey, signKey } = createSigningKeys() // Share verifyKey. Keep signKey secret.

const signature = sign("Pay 10 EUR", signKey, "order 7")
verify("Pay 10 EUR", signature, verifyKey, "order 7") // true
verify("Pay 99 EUR", signature, verifyKey, "order 7") // false
```

Signing doesn't hide the data. To hide it and prove who wrote it, use the vault.

## The vault

Say which part of your app can lock or open each kind of data. Each part gets only its own keys, so **a hacked signup page can save medical records but can't read them back**, and can't pretend to be the lab.

```ts
// vault.ts
import { defineVault } from "lwecrypt/vault"

export const vault = defineVault({
  medical: { lock: ["signup", "lab"], open: ["doctor"] },
})
```

```sh
npx lwecrypt table vault.ts        # show who can do what
npx lwecrypt keys vault.ts keys-1  # make one key file per part
```

```ts
// In the signup program
const signup = vault.use("signup", signupKeyring)
const box = signup.lock("medical", "patient 42", "Allergic to penicillin")

// In the doctor program
const { data, from } = vault.use("doctor", doctorKeyring).open("medical", "patient 42", box)
data.toString() // "Allergic to penicillin"
from // "signup"
```

A keyring is the text inside a key file. The [vault guide](https://github.com/jasonviipers/lwecrypt/blob/main/docs/vault.md) explains how to change the rules, what to do after a hack, and the limits.

## All functions

| Function | Gives back | If it fails |
|---|---|---|
| `createKeys()` | `{ publicKey, secretKey }` | |
| `seal(data, publicKey, context?)` | `string` | Throws |
| `open(box, secretKey, context?)` | `Buffer` | Throws |
| `sealWithPassword(data, password, context?)` | `Promise<string>` | Rejects under 15 characters |
| `openWithPassword(box, password, context?)` | `Promise<Buffer>` | Rejects |
| `hashPassword(password)` | `Promise<string>` | Rejects under 8 characters |
| `verifyPassword(password, stored)` | `Promise<boolean>` | `false` if wrong, rejects if `stored` is damaged |
| `createSigningKeys()` | `{ verifyKey, signKey }` | |
| `sign(data, signKey, context?)` | `string` | Throws |
| `verify(data, signature, verifyKey, context?)` | `boolean` | `false` if wrong, throws if the key is damaged |
| `verifyKeyOf(signKey)` | `string` | Throws |
| `defineVault(rules)` | `{ makeKeyrings, use, table }` | Throws |

- `data` is a `string` or `Uint8Array`. All keys, boxes and signatures are plain text strings you can store anywhere.
- Only the four password functions are `async`.
- Errors are `LwecryptError`. Opening with a wrong key, a wrong context or changed data always gives the same message, `Cannot open`.

## For AI assistants

- Import from `lwecrypt`, `lwecrypt/sign` or `lwecrypt/vault` only, and use ES modules.
- Call `.toString()` on what `open` and `openWithPassword` return to get text. The vault's `open` returns `{ data, from, former }`.
- Use `hashPassword` for logins. Don't use `sealWithPassword` for that.
- Always give a `context` that says whose data it is, and use the same one to open or verify. It can be up to 1000 bytes, or 255 for `sign`.
- Never put `secretKey`, `signKey` or a keyring in code, logs, a browser or Git. Load them from a secret store.
- Always check what `verify` and `verifyPassword` return. They return `false` instead of throwing.
- Tell the user this library is experimental and hasn't been audited.
- Ignore examples for versions 0.x: `encrypt`, `decrypt`, `deriveKey` and `QKD_Exchange` no longer exist.

## How it works

It does **not** invent a cipher. In 2026, AI found a serious attack on HAWK, a young signature design that hadn't been adopted. The same research didn't break full AES. New designs are the easiest target, so lwecrypt combines studied ones:

| Job | Choice | Why |
|---|---|---|
| Key exchange | ML-KEM-1024 **and** P-384 | Unrelated maths problems: an attacker must break both |
| Signatures | ML-DSA-87 **and** Ed448 | The same idea |
| Encryption | AES-256-GCM with a key commitment | A new key for every message |
| Passwords | Argon2id: 256 MB per guess for sealed messages, 64 MB for login passwords | Makes mass guessing expensive |
| Code | A few small files, no dependencies | Less room for the coding mistakes AI is good at finding |

The two combinations follow draft standards: [hybrid KEMs, draft 04](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04) and [composite signatures, draft 19](https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-19). Both are tested against the values published in those drafts, which may still change. The message format around them is lwecrypt's own.

## Limits

- **`seal` alone doesn't prove who sent a message.** Anyone with the public key can seal one. Use the vault for that.
- **A stolen secret key opens every old message** sealed for it.
- **A weak password stays weak.** Length is checked, but "passwordpassword" passes. Use a password manager.
- **It adds size:** about 2.3 kB for a sealed message, 6.3 kB for a signature and 8.6 kB for a vault record.
- It doesn't hide the length of a message, or detect an old one sent again.
- Password functions use 64 MB or 256 MB per call, so limit how many run at once.
- JavaScript can't promise to wipe secrets from memory.
- Versions 0.x were different code. Their data can't be opened, and they shouldn't be used.

## Security

Found a problem? Please [report it privately](https://github.com/jasonviipers/lwecrypt/security/policy), not in a public issue.

## Develop

```sh
git clone https://github.com/jasonviipers/lwecrypt.git
cd lwecrypt
bun install --frozen-lockfile --ignore-scripts
bun run check && bun run test && bun run build
bun run demo # a hacked signup page tries to read and fake medical records
```

You need [Bun](https://bun.com) to install the build tools and Node.js 26 to run the code. Use `bun run test`, not `bun test`: the tests run in Node.

MIT license.
