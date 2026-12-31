# lwecrypt

Encryption for Node.js, designed for attackers who have AI today and may have quantum computers later.

> **Experimental.** Nobody independent has reviewed this code. Don't protect real data with it yet.

## Idea

It does **not** invent a cipher. In 2026, AI found a serious attack on HAWK, a young signature design that hadn't been adopted. The same research didn't break full AES. New designs are the easiest target, so lwecrypt combines studied ones:

| Layer | Choice | Why |
|---|---|---|
| Key exchange | ML-KEM-1024 **and** P-384 | Unrelated maths problems: an attacker must break both |
| Encryption | AES-256-GCM with a key commitment | A new key for every message |
| Passwords | Argon2id: 256 MB per guess for sealed messages, 64 MB for login passwords | Makes mass guessing expensive |
| Code | A few small files, no dependencies | Less room for the coding mistakes AI is good at finding |

The key exchange follows [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04). That's a draft, so it may change. The message format around it is lwecrypt's own.

## Use

Needs Node.js 26 or later. Bun doesn't work yet. Not published to npm: the old `lwecrypt` 0.3.0 there is different code, so don't use it.

Build it and add it to your app:

```sh
git clone https://github.com/jasonviipers/lwecrypt.git
cd lwecrypt
npm ci --ignore-scripts
npm run build
npm pack
cd ../your-app
npm install ../lwecrypt/lwecrypt-2.0.0-alpha.0.tgz
```

Then:

```ts
import { createKeys, seal, open, sealWithPassword, openWithPassword, hashPassword, verifyPassword } from "lwecrypt"

const { publicKey, secretKey } = createKeys()
const box = seal("Hello", publicKey, "invoice 42")
open(box, secretKey, "invoice 42").toString() // "Hello"

const backup = await sealWithPassword("Hello", "a long password you remember")
await openWithPassword(backup, "a long password you remember")

const stored = await hashPassword("login password")
await verifyPassword("login password", stored) // true
```

## The vault

Declare which part of your app can lock or open each kind of data. A hacked signup page can save medical records but can't read them back. See [docs/vault.md](docs/vault.md), or run `npm run demo`.

## What it doesn't do

- **Prove who sent a message.** Anyone with the public key can seal one. There are no signatures.
- **Protect old messages if the secret key is stolen.** Whoever has it can open everything sealed for it.
- **Save a weak password.** Length is checked, but "passwordpassword" passes. Use a password manager.
- **Hide the length of a message**, or detect an old message sent again.
- **Limit requests.** Password calls use 64 MB or 256 MB each, so limit how many run at once.
- **Wipe secrets from memory.** JavaScript can't promise that.
- **Read data made by lwecrypt 0.x or 1.x.**

## Develop

`npm ci --ignore-scripts`, then `npm run check`, `npm test` and `npm run build`. `test/vectors.json` holds the draft's 10 published test vectors.
