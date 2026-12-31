# Security

lwecrypt is experimental and hasn't been reviewed by an independent expert. Don't protect real data with it yet.

## Report a problem

Please **don't open a public issue**. Use [private reporting on GitHub](https://github.com/jasonviipers/lwecrypt/security/advisories/new) instead: only the maintainer can see it.

Useful things to include:

- the version and your Node.js version
- what an attacker could do
- the smallest example that shows it

lwecrypt is maintained by one person in their free time, so there's no guaranteed reply time and no paid bounty. Fixes are published as a new version with a public advisory, and you'll be credited if you want.

## Supported versions

Only the newest 2.x version gets fixes. Versions 0.x are old, broken code and shouldn't be used.

## What counts

- Opening, changing or faking data without the right key
- One part of a vault doing something its rules don't allow
- Secrets leaking through errors, logs or results
- A mistake in how ML-KEM, ML-DSA, P-384, Ed448, AES-GCM or Argon2id is used

The limits listed in the [README](README.md#limits) and the [vault guide](docs/vault.md#limits) are known. A way to make one of them worse is still worth reporting.

## Check a download

Versions with **provenance** on npm were built on GitHub from this public code. To check the packages in your project, run `npm audit signatures`. Version 2.0.0-alpha.0 was published by hand and has none.
