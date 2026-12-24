import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hsalsa, xsalsa20poly1305 } from "@noble/ciphers/salsa.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { blake2b } from "@noble/hashes/blake2.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { EncryptionError } from "./Exceptions";
import { memcmp, randomBytes, symmetricNonceSize, symmetricTagLength } from "./Helpers";

export const hashSize = 32;
export const hashKeySizeMin = 16;
export const hashKeySizeMax = 64;
export const kdfContextSize = 8;
export const boxNonceSize = 24;

function concatArrayBuffers(buffer1: Uint8Array, buffer2: Uint8Array): Uint8Array {
  const ret = new Uint8Array(buffer1.length + buffer2.length);
  ret.set(buffer1, 0);
  ret.set(buffer2, buffer1.length);
  return ret;
}

function blake2bParams(key: Uint8Array | null) {
  if (key !== null && (key.length < hashKeySizeMin || key.length > hashKeySizeMax)) {
    throw new EncryptionError("Invalid hash key length");
  }
  return key === null ? { dkLen: hashSize } : { dkLen: hashSize, key };
}

// libsodium's crypto_generichash with a 32 byte output. Unlike libsodium, a key has to be 16 to 64 bytes long.
export function generichash(message: Uint8Array, key: Uint8Array | null = null): Uint8Array {
  return blake2b(message, blake2bParams(key));
}

export class GenericHashState {
  private state: ReturnType<typeof blake2b.create>;

  constructor(key: Uint8Array | null) {
    this.state = blake2b.create(blake2bParams(key));
  }

  public update(message: Uint8Array) {
    this.state.update(message);
  }

  public finalize(): Uint8Array {
    return this.state.digest();
  }
}

// libsodium's crypto_kdf_derive_from_key (crypto_kdf_blake2b) with a 32 byte subkey
export function kdfDeriveFromKey(subkeyId: number | bigint, context: Uint8Array, key: Uint8Array): Uint8Array {
  if (context.length !== kdfContextSize) {
    throw new EncryptionError("The KDF context has to be 8 bytes long");
  }
  const salt = new Uint8Array(16);
  new DataView(salt.buffer).setBigUint64(0, BigInt(subkeyId), true);
  const personalization = new Uint8Array(16);
  personalization.set(context);
  return blake2b(new Uint8Array(0), { dkLen: hashSize, key, salt, personalization });
}

function splitNonce(cipher: Uint8Array, nonceSize: number): [Uint8Array, Uint8Array] {
  if (cipher.length < nonceSize) {
    throw new EncryptionError("Ciphertext too short");
  }
  return [cipher.subarray(0, nonceSize), cipher.subarray(nonceSize)];
}

function decryptionFailed(e: unknown): never {
  throw new EncryptionError(`Decryption failed: ${(e as Error).message}`);
}

// XChaCha20-Poly1305-IETF, returning the nonce, the ciphertext and the tag
export function aeadSeal(key: Uint8Array, nonce: Uint8Array, message: Uint8Array, ad: Uint8Array | null): Uint8Array {
  return concatArrayBuffers(nonce, xchacha20poly1305(key, nonce, ad ?? undefined).encrypt(message));
}

export function aeadOpen(key: Uint8Array, cipher: Uint8Array, ad: Uint8Array | null): Uint8Array {
  const [nonce, ciphertext] = splitNonce(cipher, symmetricNonceSize);
  try {
    return xchacha20poly1305(key, nonce, ad ?? undefined).decrypt(ciphertext);
  } catch (e) {
    return decryptionFailed(e);
  }
}

// Returns the tag, and the nonce followed by the ciphertext
export function aeadSealDetached(
  key: Uint8Array,
  nonce: Uint8Array,
  message: Uint8Array,
  ad: Uint8Array | null
): [Uint8Array, Uint8Array] {
  const sealed = xchacha20poly1305(key, nonce, ad ?? undefined).encrypt(message);
  const tagStart = sealed.length - symmetricTagLength;
  return [sealed.slice(tagStart), concatArrayBuffers(nonce, sealed.subarray(0, tagStart))];
}

export function aeadOpenDetached(key: Uint8Array, cipher: Uint8Array, tag: Uint8Array, ad: Uint8Array | null) {
  const [nonce, ciphertext] = splitNonce(cipher, symmetricNonceSize);
  if (tag.length !== symmetricTagLength) {
    throw new EncryptionError("Invalid tag length");
  }
  try {
    return xchacha20poly1305(key, nonce, ad ?? undefined).decrypt(concatArrayBuffers(ciphertext, tag));
  } catch (e) {
    return decryptionFailed(e);
  }
}

// "expand 32-byte k"
const sigma = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);

function toWords(bytes: Uint8Array): Uint32Array {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return Uint32Array.from({ length: bytes.length / 4 }, (_, i) => view.getUint32(i * 4, true));
}

function fromWords(words: Uint32Array): Uint8Array {
  const ret = new Uint8Array(words.length * 4);
  const view = new DataView(ret.buffer);
  for (let i = 0; i < words.length; i++) {
    view.setUint32(i * 4, words[i], true);
  }
  return ret;
}

// libsodium's crypto_box_beforenm
export function boxBeforenm(pubkey: Uint8Array, privkey: Uint8Array): Uint8Array {
  const shared = x25519.getSharedSecret(privkey, pubkey);
  // libsodium rejects public keys of small order, which give an all-zero shared secret
  if (memcmp(shared, new Uint8Array(shared.length))) {
    throw new EncryptionError("Invalid public key");
  }
  const out = new Uint32Array(8);
  hsalsa(sigma, toWords(shared), new Uint32Array(4), out);
  return fromWords(out);
}

// XSalsa20-Poly1305 (the NaCl secretbox), returning the nonce, the tag and the ciphertext
export function secretboxSeal(key: Uint8Array, nonce: Uint8Array, message: Uint8Array): Uint8Array {
  return concatArrayBuffers(nonce, xsalsa20poly1305(key, nonce).encrypt(message));
}

export function secretboxOpen(key: Uint8Array, cipher: Uint8Array): Uint8Array {
  const [nonce, ciphertext] = splitNonce(cipher, boxNonceSize);
  try {
    return xsalsa20poly1305(key, nonce).decrypt(ciphertext);
  } catch (e) {
    return decryptionFailed(e);
  }
}

export interface KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

// libsodium's crypto_box_seed_keypair, and crypto_box_keypair without a seed
export function boxKeypair(seed?: Uint8Array): KeyPair {
  const privateKey = seed ? sha512(seed).slice(0, 32) : randomBytes(32);
  return { privateKey, publicKey: x25519.getPublicKey(privateKey) };
}

export function boxPubkey(privkey: Uint8Array): Uint8Array {
  return x25519.getPublicKey(privkey);
}

export function signPubkey(seed: Uint8Array): Uint8Array {
  return ed25519.getPublicKey(seed);
}

export function signDetached(message: Uint8Array, seed: Uint8Array): Uint8Array {
  return ed25519.sign(message, seed);
}

export function signVerifyDetached(message: Uint8Array, signature: Uint8Array, pubkey: Uint8Array): boolean {
  return ed25519.verify(signature, message, pubkey, { zip215: false });
}
