import { vault } from "./vault.ts"

const keys = vault.use("doctor", process.env.LWECRYPT_KEYRING)
const { data, from } = keys.open("medical", "patient 42", process.argv[2]!)
console.log(`"${data}", signed by ${from}`)
