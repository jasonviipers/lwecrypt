export class LwecryptError extends Error {
  override name = "LwecryptError"
}

export function bytes(data: string | Uint8Array): Buffer {
  if (typeof data !== "string") return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
  if (!data.isWellFormed()) throw new LwecryptError("Invalid text")
  return Buffer.from(data)
}

export const write = (kind: string, data: Buffer) => kind + data.toString("base64url")

export function read(kind: string, text: string): Buffer | undefined {
  if (!text.startsWith(kind)) return
  const data = Buffer.from(text.slice(kind.length), "base64url")
  return write(kind, data) === text ? data : undefined // Only one valid spelling.
}
