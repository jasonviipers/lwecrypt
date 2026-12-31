import { vault } from "./vault.ts"

const keys = vault.use("lab", process.env.LWECRYPT_KEYRING)
console.log(keys.lock("medical", "patient 42", "Blood type O"))
