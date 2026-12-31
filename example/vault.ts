import { defineVault } from "../src/vault.ts"

export const vault = defineVault({
  medical: { lock: ["signup"], open: ["doctor"] },
  invoices: { lock: ["checkout"], open: ["accounting"] },
})
