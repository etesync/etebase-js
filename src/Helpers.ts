import * as msgpack from "@msgpack/msgpack";

import { xchacha20 } from "@noble/ciphers/chacha.js";
import { base64urlnopad } from "@scure/base";

export type base64 = string;

export const symmetricKeyLength = 32;
export const symmetricTagLength = 16;
export const symmetricNonceSize = 24;

// getRandomValues() fills at most 65536 bytes at a time
const maxRandomChunk = 65536;

export function randomBytes(length: number): Uint8Array {
  const ret = new Uint8Array(length);
  for (let i = 0; i < length; i += maxRandomChunk) {
    globalThis.crypto.getRandomValues(ret.subarray(i, i + maxRandomChunk));
  }
  return ret;
}

// etebase-rs's randombytes_deterministic, which isn't libsodium's: it uses XChaCha20 rather than ChaCha20-IETF
export function randomBytesDeterministic(length: number, seed: Uint8Array): Uint8Array {
  const nonce = new Uint8Array(24);
  nonce.set(fromString("LibsodiumDRG"));
  return xchacha20(seed, nonce, new Uint8Array(length));
}

// libsodium's randombytes_uniform, taking its random values from random
export function randomUniformWith(upperBound: number, random: () => number): number {
  if (upperBound < 2) {
    return 0;
  }
  // 2^32 mod upperBound: rejecting values below it removes the modulo bias
  const min = (2 ** 32 - upperBound) % upperBound;
  for (;;) {
    const r = random();
    if (r >= min) {
      return r % upperBound;
    }
  }
}

export function randomUniform(upperBound: number): number {
  return randomUniformWith(upperBound, () => new DataView(randomBytes(4).buffer).getUint32(0, true));
}

// URL-safe base64 without padding
export function toBase64(input: string | Uint8Array): string {
  return base64urlnopad.encode(typeof input === "string" ? fromString(input) : input);
}

export function fromBase64(input: string): Uint8Array {
  return base64urlnopad.decode(input);
}

export function toString(input: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(input);
}

export function fromString(input: string): Uint8Array {
  return new TextEncoder().encode(input);
}

// Constant time for buffers of the same length
export function memcmp(b1: Uint8Array, b2: Uint8Array): boolean {
  if (b1.length !== b2.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < b1.length; i++) {
    diff |= b1[i] ^ b2[i];
  }
  return diff === 0;
}

// Fisher–Yates shuffle - an unbiased shuffler
// The returend indices of where item is now.
// So if the first item moved to position 3: ret[0] = 3
export function shuffle<T>(a: T[]): number[] {
  const len = a.length;
  const shuffledIndices = new Array(len);

  // Fill up with the indices
  for (let i = 0; i < len; i++) {
    shuffledIndices[i] = i;
  }

  for (let i = 0; i < len; i++) {
    const j = i + randomUniform(len - i);
    const tmp = a[i];
    a[i] = a[j];
    a[j] = tmp;

    // Also swap the index array
    const tmp2 = shuffledIndices[i];
    shuffledIndices[i] = shuffledIndices[j];
    shuffledIndices[j] = tmp2;
  }

  const ret = new Array(len);
  for (let i = 0; i < len; i++) {
    ret[shuffledIndices[i]] = i;
  }

  return ret;
}

export function getPadding(length: number): number {
  // Use the padme padding scheme for efficiently
  // https://www.petsymposium.org/2019/files/papers/issue4/popets-2019-0056.pdf

  // We want a minimum pad size of 4k
  if (length < 1 << 14) {
    const size = (1 << 10) - 1;
    // We add 1 so we always have some padding
    return (length | size) + 1;
  }

  const e = Math.floor(Math.log2(length));
  const s = Math.floor(Math.log2(e)) + 1;
  const lastBits = e - s;
  const bitMask = 2 ** lastBits - 1;
  return (length + bitMask) & ~bitMask;
}

// FIXME: we should properly pad the meta and probably change these functions
// This function is the same as bufferPad, but doesn't enforce a large minimum padding size
export function bufferPadSmall(buf: Uint8Array): Uint8Array {
  return bufferPadFixed(buf, buf.length + 1);
}

export function bufferPad(buf: Uint8Array): Uint8Array {
  return bufferPadFixed(buf, getPadding(buf.length));
}

export function bufferUnpad(buf: Uint8Array): Uint8Array {
  if (buf.length === 0) {
    return buf;
  }

  // We pass the buffer's length as the block size because due to padme there's always some variable-sized padding.
  return bufferUnpadFixed(buf, buf.length);
}

const paddingMarker = 0x80;

// libsodium's sodium_pad: a 0x80 byte, and then zeros up to the next multiple of blocksize
export function bufferPadFixed(buf: Uint8Array, blocksize: number): Uint8Array {
  if (blocksize <= 0) {
    throw new Error("Invalid block size");
  }
  const ret = new Uint8Array(buf.length + blocksize - (buf.length % blocksize));
  ret.set(buf);
  ret[buf.length] = paddingMarker;
  return ret;
}

export function bufferUnpadFixed(buf: Uint8Array, blocksize: number): Uint8Array {
  if (buf.length === 0) {
    return buf;
  }

  // A port of libsodium's constant-time sodium_unpad
  if (blocksize <= 0 || buf.length < blocksize) {
    throw new Error("Unsupported/invalid padding");
  }
  let acc = 0;
  let valid = 0;
  let padLen = 0;
  for (let i = 0; i < blocksize; i++) {
    const c = buf[buf.length - 1 - i];
    const isBarrier = ((((acc - 1) & (padLen - 1) & ((c ^ paddingMarker) - 1)) >>> 8) & 1) >>> 0;
    acc |= c;
    padLen |= i & -isBarrier;
    valid |= isBarrier;
  }
  if (valid !== 1) {
    throw new Error("Unsupported/invalid padding");
  }
  return buf.subarray(0, buf.length - 1 - padLen);
}

export function msgpackEncode(value: unknown): Uint8Array {
  const options = { ignoreUndefined: true };
  return msgpack.encode(value, options);
}

export function msgpackDecode(buffer: ArrayLike<number> | ArrayBuffer): unknown {
  return msgpack.decode(buffer);
}

export function numToUint8Array(num: number): Uint8Array {
  // We are using little-endian because on most platforms it'll mean zero-conversion
  return new Uint8Array([num & 255, (num >> 8) & 255, (num >> 16) & 255, (num >> 24) & 255]);
}

export function numFromUint8Array(buf: Uint8Array): number {
  if (buf.length !== 4) {
    throw new Error("numFromUint8Array: buffer should be of length 4.");
  }

  return buf[0] + (buf[1] << 8) + (buf[2] << 16) + ((buf[3] << 23) >>> 0) * 2;
}
