// The attacker controls the signup program and wants a fake result that seems to come from the lab.
import { vault } from "./vault.ts"

const stolen = JSON.parse(Buffer.from(process.env.LWECRYPT_KEYRING!.slice("lwe2-keyring-".length), "base64url").toString())
const pretending = "lwe2-keyring-" + Buffer.from(JSON.stringify({ ...stolen, part: "lab" })).toString("base64url")
console.log(vault.use("lab", pretending).lock("medical", "patient 42", "Not allergic to anything"))
