// The signup page. It only holds its own keyring.
import { vault } from "./vault.ts"

const keys = vault.use("signup", process.env.LWECRYPT_KEYRING)
console.log(keys.lock("medical", "patient 42", "Allergic to penicillin"))
