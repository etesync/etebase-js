import { argon2id as hashWasmArgon2id } from "hash-wasm";
import _sodium from "libsodium-wrappers";

const sodium = _sodium;

export interface Argon2Params {
  password: string;
  salt: Uint8Array;
  passes: number;
  memoryKiB: number;
}

export type Argon2Backend = (params: Argon2Params) => Promise<Uint8Array>;

export const argon2HashLength = 32;

export class Argon2Unavailable extends Error {}

function utf8(input: string): Uint8Array {
  return new TextEncoder().encode(input);
}

export const argon2Node: Argon2Backend = async ({ password, salt, passes, memoryKiB }) => {
  // getBuiltinModule rather than an import, so that bundlers for other platforms don't try to resolve node:crypto
  const nodeProcess = (globalThis as any).process;
  const nodeCrypto =
    typeof nodeProcess?.getBuiltinModule === "function" ? nodeProcess.getBuiltinModule("node:crypto") : undefined;
  if (typeof nodeCrypto?.argon2 !== "function") {
    throw new Argon2Unavailable("node:crypto has no argon2");
  }
  return new Promise((resolve, reject) => {
    nodeCrypto.argon2(
      "argon2id",
      { message: utf8(password), nonce: salt, parallelism: 1, tagLength: argon2HashLength, memory: memoryKiB, passes },
      (err: Error | null, key: Uint8Array) => (err ? reject(err) : resolve(new Uint8Array(key)))
    );
  });
};

export const argon2WebCrypto: Argon2Backend = async ({ password, salt, passes, memoryKiB }) => {
  const subtle: any = (globalThis as any).crypto?.subtle;
  if (!subtle) {
    throw new Argon2Unavailable("No WebCrypto");
  }
  const key = await subtle.importKey("raw-secret", utf8(password), "Argon2id", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "Argon2id", nonce: salt, parallelism: 1, memory: memoryKiB, passes },
    key,
    argon2HashLength * 8
  );
  return new Uint8Array(bits);
};

export const argon2HashWasm: Argon2Backend = async ({ password, salt, passes, memoryKiB }) => {
  if (password === "") {
    throw new Argon2Unavailable("hash-wasm rejects empty passwords");
  }
  return hashWasmArgon2id({
    password: utf8(password),
    salt,
    parallelism: 1,
    iterations: passes,
    memorySize: memoryKiB,
    hashLength: argon2HashLength,
    outputType: "binary",
  });
};

export const argon2Libsodium: Argon2Backend = async ({ password, salt, passes, memoryKiB }) => {
  return sodium.crypto_pwhash(
    argon2HashLength,
    utf8(password),
    salt,
    passes,
    memoryKiB * 1024,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  );
};
