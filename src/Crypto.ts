import { base64 } from "@scure/base";
import type rnsodiumType from "react-native-sodium";
import { type Argon2Backend, argon2HashLength, argon2HashWasm, argon2Node, argon2WebCrypto } from "./Argon2";
import { Rollsum } from "./Chunker";
import * as Constants from "./Constants";
import { ProgrammingError } from "./Exceptions";
import { fromString, numToUint8Array, randomBytes, symmetricNonceSize } from "./Helpers";
import {
  aeadOpen,
  aeadOpenDetached,
  aeadSeal,
  aeadSealDetached,
  boxBeforenm,
  boxKeypair,
  boxNonceSize,
  boxPubkey,
  GenericHashState,
  generichash,
  type KeyPair,
  kdfDeriveFromKey,
  secretboxOpen,
  secretboxSeal,
  signDetached,
  signPubkey,
  signVerifyDetached,
} from "./Primitives";

let rnsodium: typeof rnsodiumType;

export function _setRnSodium(rnsodium_: any) {
  rnsodium = rnsodium_;
}

export const ready: Promise<void> = Promise.resolve();

export function concatArrayBuffers(buffer1: Uint8Array, buffer2: Uint8Array): Uint8Array {
  const ret = new Uint8Array(buffer1.length + buffer2.length);
  ret.set(buffer1, 0);
  ret.set(buffer2, buffer1.length);
  return ret;
}

export function concatArrayBuffersArrays(buffers: Uint8Array[]): Uint8Array {
  const length = buffers.reduce((x, y) => x + y.length, 0);
  const ret = new Uint8Array(length);
  let pos = 0;
  for (const buffer of buffers) {
    ret.set(buffer, pos);
    pos += buffer.length;
  }
  return ret;
}

export enum KeyDerivationDifficulty {
  Hard = 90,
  Medium = 50,
  Easy = 10,
}

const argon2SaltSize = 16;
// libsodium's crypto_pwhash_ALG_ARGON2ID13
const argon2id13 = 2;

export async function deriveKey(
  salt: Uint8Array,
  password: string,
  difficulty = KeyDerivationDifficulty.Hard
): Promise<Uint8Array> {
  if (password === "") {
    throw new ProgrammingError("The password can't be empty.");
  }
  salt = salt.subarray(0, argon2SaltSize);
  // libsodium's crypto_pwhash_OPSLIMIT_SENSITIVE, _MODERATE and _INTERACTIVE
  let passes: number;

  switch (difficulty) {
    case KeyDerivationDifficulty.Hard:
      passes = 4;
      break;
    case KeyDerivationDifficulty.Medium:
      passes = 3;
      break;
    case KeyDerivationDifficulty.Easy:
      passes = 2;
      break;
    default:
      throw new ProgrammingError("Passed invalid difficulty.");
  }

  // libsodium's crypto_pwhash_MEMLIMIT_MODERATE
  const params = { password, salt, passes, memoryKiB: 256 * 1024 };
  const backends: Argon2Backend[] = [argon2Node, argon2WebCrypto, argon2HashWasm];
  if (rnsodium) {
    backends.unshift(argon2ReactNative);
  }
  let error: unknown;
  for (const backend of backends) {
    try {
      return await backend(params);
    } catch (e) {
      error = e;
    }
  }
  throw error;
}

const argon2ReactNative: Argon2Backend = async ({ password, salt, passes, memoryKiB }) => {
  // react-native-sodium takes and returns standard base64 with padding
  const ret = await rnsodium.crypto_pwhash(
    argon2HashLength,
    base64.encode(fromString(password)),
    base64.encode(salt),
    passes,
    memoryKiB * 1024,
    argon2id13
  );
  return base64.decode(ret);
};

export class CryptoManager {
  protected version: number;
  protected cipherKey: Uint8Array;
  protected macKey: Uint8Array;
  protected asymKeySeed: Uint8Array;
  protected subDerivationKey: Uint8Array;
  protected determinsticEncryptionKey: Uint8Array;

  constructor(key: Uint8Array, keyContext: string, version: number = Constants.CURRENT_VERSION) {
    const context = fromString(keyContext.padEnd(8));

    this.version = version;

    this.cipherKey = kdfDeriveFromKey(1, context, key);
    this.macKey = kdfDeriveFromKey(2, context, key);
    this.asymKeySeed = kdfDeriveFromKey(3, context, key);
    this.subDerivationKey = kdfDeriveFromKey(4, context, key);
    this.determinsticEncryptionKey = kdfDeriveFromKey(5, context, key);
  }

  public encrypt(message: Uint8Array, additionalData: Uint8Array | null = null): Uint8Array {
    return aeadSeal(this.cipherKey, randomBytes(symmetricNonceSize), message, additionalData);
  }

  public decrypt(nonceCiphertext: Uint8Array, additionalData: Uint8Array | null = null): Uint8Array {
    return aeadOpen(this.cipherKey, nonceCiphertext, additionalData);
  }

  public encryptDetached(message: Uint8Array, additionalData: Uint8Array | null = null): [Uint8Array, Uint8Array] {
    return aeadSealDetached(this.cipherKey, randomBytes(symmetricNonceSize), message, additionalData);
  }

  public decryptDetached(
    nonceCiphertext: Uint8Array,
    mac: Uint8Array,
    additionalData: Uint8Array | null = null
  ): Uint8Array {
    return aeadOpenDetached(this.cipherKey, nonceCiphertext, mac, additionalData);
  }

  public verify(nonceCiphertext: Uint8Array, mac: Uint8Array, additionalData: Uint8Array | null = null): boolean {
    aeadOpenDetached(this.cipherKey, nonceCiphertext, mac, additionalData);
    return true;
  }

  public deterministicEncrypt(message: Uint8Array, additionalData: Uint8Array | null = null): Uint8Array {
    const nonce = this.calculateMac(message).subarray(0, symmetricNonceSize);
    return aeadSeal(this.determinsticEncryptionKey, nonce, message, additionalData);
  }

  public deterministicDecrypt(nonceCiphertext: Uint8Array, additionalData: Uint8Array | null = null): Uint8Array {
    return aeadOpen(this.determinsticEncryptionKey, nonceCiphertext, additionalData);
  }

  public deriveSubkey(salt: Uint8Array): Uint8Array {
    return generichash(this.subDerivationKey, salt);
  }

  public getCryptoMac(withKey = true) {
    const key = withKey ? this.macKey : null;
    return new CryptoMac(key);
  }

  public calculateMac(message: Uint8Array, withKey = true) {
    const key = withKey ? this.macKey : null;
    return generichash(message, key);
  }

  public getChunker() {
    return new Rollsum();
  }
}

export class LoginCryptoManager {
  private seed: Uint8Array;
  private publicKey: Uint8Array;

  private constructor(seed: Uint8Array) {
    this.seed = seed;
    this.publicKey = signPubkey(seed);
  }

  public static keygen(seed: Uint8Array) {
    return new this(seed);
  }

  public signDetached(message: Uint8Array): Uint8Array {
    return signDetached(message, this.seed);
  }

  public static verifyDetached(message: Uint8Array, signature: Uint8Array, pubkey: Uint8Array): boolean {
    return signVerifyDetached(message, signature, pubkey);
  }

  public get pubkey() {
    return this.publicKey;
  }
}

export class BoxCryptoManager {
  private keypair: KeyPair;

  private constructor(keypair: KeyPair) {
    this.keypair = keypair;
  }

  public static keygen(seed?: Uint8Array) {
    return new this(boxKeypair(seed));
  }

  public static fromPrivkey(privkey: Uint8Array) {
    return new this({ privateKey: privkey, publicKey: boxPubkey(privkey) });
  }

  public encrypt(message: Uint8Array, pubkey: Uint8Array): Uint8Array {
    const key = boxBeforenm(pubkey, this.keypair.privateKey);
    return secretboxSeal(key, randomBytes(boxNonceSize), message);
  }

  public decrypt(nonceCiphertext: Uint8Array, pubkey: Uint8Array): Uint8Array {
    const key = boxBeforenm(pubkey, this.keypair.privateKey);
    return secretboxOpen(key, nonceCiphertext);
  }

  public get pubkey() {
    return this.keypair.publicKey;
  }

  public get privkey() {
    return this.keypair.privateKey;
  }
}

export class CryptoMac {
  private state: GenericHashState;

  constructor(key: Uint8Array | null, length = 32) {
    if (length !== 32) {
      throw new ProgrammingError("Only 32 byte MACs are supported.");
    }
    this.state = new GenericHashState(key);
  }

  public updateWithLenPrefix(messageChunk: Uint8Array) {
    this.state.update(numToUint8Array(messageChunk.length));
    this.state.update(messageChunk);
  }

  public update(messageChunk: Uint8Array) {
    this.state.update(messageChunk);
  }

  public finalize() {
    return this.state.finalize();
  }
}

function getEncodedChunk(content: Uint8Array, offset: number) {
  const num = ((content[offset] << 16) + (content[offset + 1] << 8) + content[offset + 2]) % 100000;
  return num.toString().padStart(5, "0");
}

export function getPrettyFingerprint(content: Uint8Array, delimiter = "   ") {
  const fingerprint = generichash(content);

  /* We use 3 bytes each time to generate a 5 digit number - this means 10 pairs for bytes 0-29
   * We then use bytes 29-31 for another number, and then the 3 most significant bits of each first byte for the last.
   */
  let ret = "";
  let lastNum = 0;
  for (let i = 0; i < 10; i++) {
    const suffix = i % 4 === 3 ? "\n" : delimiter;
    ret += getEncodedChunk(fingerprint, i * 3) + suffix;
    lastNum = (lastNum << 3) | ((fingerprint[i] & 0xe0) >>> 5);
  }
  ret += getEncodedChunk(fingerprint, 29) + delimiter;
  ret += (lastNum % 100000).toString().padStart(5, "0");
  return ret;
}
