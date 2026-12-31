import { types } from "node:util"

export class LwecryptError extends Error {
  override name = "LwecryptError"
}

export function bytes(data: string | Uint8Array): Buffer {
  if (typeof data === "string") return text(data)
  // Without this, parsed JSON such as { "buffer": "signed text", "amount": 9999 } would pass as the signed text.
  if (!types.isUint8Array(data)) throw new LwecryptError("Use a string or Uint8Array")
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
}

export function text(value: string): Buffer {
  if (typeof value !== "string" || !value.isWellFormed()) throw new LwecryptError("Invalid text")
  return Buffer.from(value)
}

export const write = (kind: string, data: Buffer) => kind + data.toString("base64url")

export function read(kind: string, text: string): Buffer | undefined {
  if (typeof text !== "string" || !text.startsWith(kind)) return
  const data = Buffer.from(text.slice(kind.length), "base64url")
  return write(kind, data) === text ? data : undefined // Only one valid spelling.
}
