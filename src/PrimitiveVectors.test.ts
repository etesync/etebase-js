import _sodium from "libsodium-wrappers";
import { beforeAll, describe, expect, it } from "vitest";
import { Argon2Unavailable, argon2HashWasm, argon2Libsodium, argon2Node, argon2WebCrypto } from "./Argon2";
import {
  BoxCryptoManager,
  CryptoMac,
  CryptoManager,
  deriveKey,
  getPrettyFingerprint,
  LoginCryptoManager,
  ready,
} from "./Crypto";
import {
  bufferPad,
  bufferPadFixed,
  bufferPadSmall,
  bufferUnpad,
  bufferUnpadFixed,
  fromBase64,
  randomBytesDeterministic,
  toBase64,
} from "./Helpers";
import { AD_TAG, b64, b64Encode, KEY_TAG, loadPrimitives, MSG_TAG, pattern, SALT_TAG } from "./TestVectors";

// The primitives that etebase-js calls on libsodium directly, rather than through a wrapper of its own
const sodium = _sodium;

beforeAll(async () => {
  await ready;
});

function fails(fn: () => unknown): boolean {
  try {
    fn();
    return false;
  } catch {
    return true;
  }
}

function attempt<T>(fn: () => T): T | null {
  try {
    return fn();
  } catch {
    return null;
  }
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const ret = new Uint8Array(parts.reduce((len, part) => len + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    ret.set(part, offset);
    offset += part.length;
  }
  return ret;
}

function flipped(buf: Uint8Array, index: number): Uint8Array {
  const ret = buf.slice();
  ret[index] ^= 1;
  return ret;
}

function ad(len: number | null): Uint8Array | null {
  return len === null ? null : pattern(len, AD_TAG);
}

function hex(buf: Uint8Array | null): string | null {
  return buf === null ? null : Buffer.from(buf).toString("hex");
}

function digest(buf: Uint8Array): string {
  return b64Encode(sodium.crypto_generichash(32, buf));
}

describe("argon2", () => {
  const vectors = loadPrimitives("argon2").derive_key;

  it("derive_key", async () => {
    for (const v of vectors) {
      const key = await deriveKey(b64(v.salt), v.password);
      expect.soft(b64Encode(key), `password ${JSON.stringify(v.password)}`).toBe(v.key);
    }
  }, 120_000);

  // deriveKey uses the first of these that works, so check each one on its own. These are Etebase's parameters.
  const backends = {
    node: argon2Node,
    webcrypto: argon2WebCrypto,
    "hash-wasm": argon2HashWasm,
    libsodium: argon2Libsodium,
  };
  for (const [name, backend] of Object.entries(backends)) {
    it(`derive_key with ${name}`, async () => {
      for (const v of vectors) {
        const params = { password: v.password, salt: b64(v.salt), passes: 4, memoryKiB: 256 * 1024 };
        if (name === "hash-wasm" && v.password === "") {
          continue;
        }
        expect.soft(b64Encode(await backend(params)), `password ${JSON.stringify(v.password)}`).toBe(v.key);
      }
    }, 120_000);
  }

  it("the hash-wasm backend rejects empty passwords, so deriveKey moves on", async () => {
    const params = { password: "", salt: new Uint8Array(16), passes: 1, memoryKiB: 8 };
    await expect(argon2HashWasm(params)).rejects.toBeInstanceOf(Argon2Unavailable);
  });
});

describe("crypto_manager", () => {
  const vectors = loadPrimitives("crypto_manager").crypto_managers;

  function cryptoManager(v: any) {
    return new CryptoManager(b64(v.key), v.context, v.version);
  }

  it("key derivation, subkeys and macs", () => {
    for (const v of vectors) {
      const cm = cryptoManager(v);
      expect.soft(b64Encode((cm as any).asymKeySeed), `context ${v.context}`).toBe(v.asym_key_seed);
      for (const x of v.subkeys) {
        const subkey = attempt(() => cm.deriveSubkey(pattern(x.salt_len, SALT_TAG)));
        expect.soft(subkey && b64Encode(subkey), `salt length ${x.salt_len}`).toBe(x.subkey);
      }
      for (const x of v.macs) {
        const mac = cm.calculateMac(pattern(x.msg_len, MSG_TAG));
        expect.soft(b64Encode(mac), `msg length ${x.msg_len}`).toBe(x.mac);
      }
    }
  });

  it("deterministic", () => {
    for (const v of vectors) {
      const cm = cryptoManager(v);
      for (const x of v.deterministic) {
        const msg = pattern(x.msg_len, MSG_TAG);
        const label = `msg length ${x.msg_len} ad length ${x.ad_len}`;
        expect.soft(b64Encode(cm.deterministicEncrypt(msg, ad(x.ad_len))), label).toBe(x.cipher);
        expect.soft(hex(attempt(() => cm.deterministicDecrypt(b64(x.cipher), ad(x.ad_len)))), label).toBe(hex(msg));
      }
    }
  });

  it("encrypted", () => {
    for (const v of vectors) {
      const cm = cryptoManager(v);
      for (const x of v.encrypted) {
        const msg = pattern(x.msg_len, MSG_TAG);
        const additional = ad(x.ad_len);
        const cipher = b64(x.cipher);
        const label = `msg length ${x.msg_len} ad length ${x.ad_len}`;
        expect.soft(hex(attempt(() => cm.decrypt(cipher, additional))), label).toBe(hex(msg));
        const wrongAd = additional === null ? new Uint8Array([0]) : concat(additional, new Uint8Array([0]));
        expect
          .soft(
            fails(() => cm.decrypt(cipher, wrongAd)),
            `${label}: wrong additional data`
          )
          .toBe(true);
        expect
          .soft(
            fails(() => cm.decrypt(flipped(cipher, cipher.length - 1), additional)),
            `${label}: tampered`
          )
          .toBe(true);
      }
    }
  });

  it("detached", () => {
    for (const v of vectors) {
      const cm = cryptoManager(v);
      for (const x of v.detached) {
        const msg = pattern(x.msg_len, MSG_TAG);
        const additional = ad(x.ad_len);
        const cipher = b64(x.cipher);
        const tag = b64(x.tag);
        const label = `msg length ${x.msg_len} ad length ${x.ad_len}`;
        expect.soft(hex(attempt(() => cm.decryptDetached(cipher, tag, additional))), label).toBe(hex(msg));
        expect
          .soft(
            attempt(() => cm.verify(cipher, tag, additional)),
            label
          )
          .toBe(true);
        expect
          .soft(hex(attempt(() => cm.decrypt(concat(cipher, tag), additional))), `${label}: combined`)
          .toBe(hex(msg));
        const badTag = flipped(tag, 0);
        expect
          .soft(
            fails(() => cm.decryptDetached(cipher, badTag, additional)),
            `${label}: tampered tag`
          )
          .toBe(true);
        expect
          .soft(
            fails(() => cm.verify(cipher, badTag, additional)),
            `${label}: verify tampered tag`
          )
          .toBe(true);
      }
    }
  });
});

it("crypto_mac", () => {
  for (const v of loadPrimitives("crypto_mac").crypto_macs) {
    const mac = new CryptoMac(v.key === null ? null : b64(v.key));
    for (const update of v.updates) {
      const msg = pattern(update.msg_len, MSG_TAG);
      if (update.len_prefix) {
        mac.updateWithLenPrefix(msg);
      } else {
        mac.update(msg);
      }
    }
    expect.soft(b64Encode(mac.finalize()), JSON.stringify({ key: v.key, updates: v.updates })).toBe(v.mac);
  }
});

it("fingerprint", () => {
  for (const v of loadPrimitives("fingerprint").fingerprints) {
    expect.soft(getPrettyFingerprint(b64(v.input)), `input ${v.input}`).toBe(v.fingerprint);
  }
});

it("login", () => {
  for (const v of loadPrimitives("login").login) {
    const manager = LoginCryptoManager.keygen(b64(v.seed));
    expect.soft(b64Encode(manager.pubkey), `seed ${v.seed}`).toBe(v.pubkey);
    for (const x of v.signatures) {
      const signature = manager.signDetached(pattern(x.msg_len, MSG_TAG));
      expect.soft(b64Encode(signature), `seed ${v.seed} msg length ${x.msg_len}`).toBe(x.signature);
    }
  }
});

describe("box", () => {
  const vectors = loadPrimitives("box");

  it("keypairs and from_privkey", () => {
    for (const v of vectors.keypairs) {
      const manager = BoxCryptoManager.keygen(b64(v.seed));
      expect.soft(b64Encode(manager.pubkey), `seed ${v.seed}`).toBe(v.pubkey);
      expect.soft(b64Encode(manager.privkey), `seed ${v.seed}`).toBe(v.privkey);
      const fromPrivkey = BoxCryptoManager.fromPrivkey(b64(v.privkey));
      expect.soft(b64Encode(fromPrivkey.pubkey), `privkey ${v.privkey}`).toBe(v.pubkey);
      expect.soft(b64Encode(fromPrivkey.privkey), `privkey ${v.privkey}`).toBe(v.privkey);
    }
    for (const v of vectors.from_privkey) {
      const manager = BoxCryptoManager.fromPrivkey(b64(v.privkey));
      expect.soft(b64Encode(manager.pubkey), `privkey ${v.privkey}`).toBe(v.pubkey);
    }
  });

  it("messages", () => {
    for (const v of vectors.messages) {
      const sender = BoxCryptoManager.keygen(b64(v.sender_seed));
      const receiver = BoxCryptoManager.keygen(b64(v.receiver_seed));
      const msg = pattern(v.msg_len, MSG_TAG);
      const cipher = b64(v.cipher);
      const label = `msg length ${v.msg_len}`;
      expect.soft(hex(attempt(() => receiver.decrypt(cipher, sender.pubkey))), `${label}: receiver`).toBe(hex(msg));
      expect.soft(hex(attempt(() => sender.decrypt(cipher, receiver.pubkey))), `${label}: sender`).toBe(hex(msg));
      expect
        .soft(
          fails(() => receiver.decrypt(flipped(cipher, cipher.length - 1), sender.pubkey)),
          `${label}: tampered`
        )
        .toBe(true);
    }
  });

  it("top_bit_pubkeys", () => {
    for (const v of vectors.top_bit_pubkeys) {
      const sender = BoxCryptoManager.keygen(b64(v.sender_seed));
      const msg = pattern(v.msg_len, MSG_TAG);
      const cipher = b64(v.cipher);
      expect
        .soft(
          hex(attempt(() => sender.decrypt(cipher, b64(v.receiver_pubkey)))),
          `receiver pubkey ${v.receiver_pubkey}`
        )
        .toBe(hex(msg));
    }
  });

  it("beforenm", () => {
    for (const v of vectors.beforenm) {
      const shared = attempt(() => sodium.crypto_box_beforenm(b64(v.pubkey), b64(v.privkey)));
      expect.soft(shared && b64Encode(shared), `pubkey ${v.pubkey}`).toBe(v.shared);
    }
  });
});

describe("randombytes", () => {
  const vectors = loadPrimitives("randombytes");

  it("deterministic", () => {
    for (const v of vectors.deterministic) {
      expect.soft(b64Encode(randomBytesDeterministic(v.size, b64(v.seed))), `size ${v.size}`).toBe(v.output);
    }
  });

  // etebase-js calls libsodium's randombytes_uniform, which has no way to supply the random values
  it.skip("uniform");
});

it("base64", () => {
  const vectors = loadPrimitives("base64");
  for (const v of vectors.encode) {
    expect.soft(toBase64(pattern(v.msg_len, MSG_TAG)), `msg length ${v.msg_len}`).toBe(v.output);
  }
  for (const v of vectors.decode) {
    const decoded = attempt(() => fromBase64(v.input));
    expect.soft(decoded && Array.from(decoded), `input ${JSON.stringify(v.input)}`).toEqual(v.output);
  }
});

describe("padding", () => {
  const vectors = loadPrimitives("padding");

  it("pad_fixed, pad_small, pad_fixed_large and pad", () => {
    for (const v of vectors.pad_fixed) {
      const padded = bufferPadFixed(pattern(v.msg_len, MSG_TAG), v.block_size);
      expect.soft(b64Encode(padded), `msg length ${v.msg_len} block size ${v.block_size}`).toBe(v.output);
    }
    for (const v of vectors.pad_small) {
      expect.soft(b64Encode(bufferPadSmall(pattern(v.msg_len, MSG_TAG))), `msg length ${v.msg_len}`).toBe(v.output);
    }
    for (const v of vectors.pad_fixed_large) {
      const msg = pattern(v.msg_len, MSG_TAG);
      const padded = bufferPadFixed(msg, v.block_size);
      const label = `msg length ${v.msg_len} block size ${v.block_size}`;
      expect.soft(padded.length, label).toBe(v.padded_len);
      expect.soft(digest(padded), label).toBe(v.digest);
      expect.soft(hex(attempt(() => bufferUnpadFixed(padded, v.block_size))), label).toBe(hex(msg));
    }
    for (const v of vectors.pad) {
      const msg = pattern(v.msg_len, MSG_TAG);
      const padded = bufferPad(msg);
      const label = `msg length ${v.msg_len}`;
      expect.soft(padded.length, label).toBe(v.padded_len);
      expect.soft(digest(padded), label).toBe(v.digest);
      expect.soft(hex(attempt(() => bufferUnpad(padded))), label).toBe(hex(msg));
    }
  });

  it("unpad", () => {
    for (const v of vectors.unpad) {
      const output = attempt(() => bufferUnpadFixed(b64(v.input), v.block_size));
      expect.soft(output && b64Encode(output), `input ${v.input} block size ${v.block_size}`).toBe(v.output);
    }
  });

  function unpadLength(input: Uint8Array, blockSize: number): number | null {
    const output = attempt(() => bufferUnpadFixed(input, blockSize));
    if (output === null) {
      return null;
    }
    expect
      .soft(hex(output), `input ${hex(input)} block size ${blockSize}: output is the start of the input`)
      .toBe(hex(input.subarray(0, output.length)));
    return output.length;
  }

  it("unpad_exhaustive", () => {
    const { alphabet, max_len: maxLen, lengths } = vectors.unpad_exhaustive;
    const inputs: Uint8Array[] = [];
    for (let len = 0; len <= maxLen; len++) {
      for (let idx = 0; idx < alphabet.length ** len; idx++) {
        const input = new Uint8Array(len);
        for (let i = 0; i < len; i++) {
          input[i] = alphabet[Math.floor(idx / alphabet.length ** i) % alphabet.length];
        }
        inputs.push(input);
      }
    }
    expect(lengths.length).toBe(maxLen + 1);
    lengths.forEach((expected: string, blockSizeIndex: number) => {
      const blockSize = blockSizeIndex + 1;
      expect(expected.length).toBe(inputs.length);
      inputs.forEach((input, i) => {
        const want = expected[i] === "-" ? null : Number(expected[i]);
        expect.soft(unpadLength(input, blockSize), `input ${hex(input)} block size ${blockSize}`).toBe(want);
      });
    });
  });

  it("unpad_random", () => {
    const { block_sizes: blockSizes, max_len: maxLen, lengths, whole } = vectors.unpad_random;
    expect(lengths.length).toBe(256);
    expect(whole.length).toBe(256);
    for (let i = 0; i < 256; i++) {
      const input = pattern(i % (maxLen + 1), i).map((b) => (b % 5 <= 1 ? 0x00 : b % 5 === 2 ? 0x80 : b));
      expect(lengths[i].length).toBe(blockSizes.length);
      blockSizes.forEach((blockSize: number, j: number) => {
        expect.soft(unpadLength(input, blockSize), `input ${hex(input)} block size ${blockSize}`).toBe(lengths[i][j]);
      });
      expect
        .soft(attempt(() => bufferUnpad(input))?.length ?? null, `input ${hex(input)}: buffer_unpad`)
        .toBe(whole[i]);
    }
  });
});

it("generichash", () => {
  for (const v of loadPrimitives("generichash").generichash) {
    const key = v.key_len === null ? null : pattern(v.key_len, KEY_TAG);
    const hash = attempt(() => sodium.crypto_generichash(32, pattern(v.msg_len, MSG_TAG), key));
    expect.soft(hash && b64Encode(hash), `msg length ${v.msg_len} key length ${v.key_len}`).toBe(v.hash);
  }
});

describe("kdf", () => {
  // libsodium-wrappers 0.7.6 only takes ids that fit in a signed 32 bit integer, and the context as a string,
  // which it UTF-8 encodes, so contexts that aren't valid UTF-8 can't be passed.
  const maxId = 2 ** 31 - 1;
  const decoder = new TextDecoder("utf-8", { fatal: true });

  function contextString(context: Uint8Array): string | null {
    try {
      return decoder.decode(context);
    } catch {
      return null;
    }
  }

  const vectors = loadPrimitives("kdf").kdf.map((v: any) => ({
    ...v,
    contextString: contextString(b64(v.context)),
    usable: BigInt(v.id) <= BigInt(maxId),
  }));

  it("ids and contexts libsodium-wrappers can take", () => {
    const usable = vectors.filter((v: any) => v.usable && v.contextString !== null);
    expect(usable.length).toBeGreaterThan(0);
    for (const v of usable) {
      const subkey = sodium.crypto_kdf_derive_from_key(32, Number(v.id), v.contextString, b64(v.key));
      expect.soft(b64Encode(subkey), `id ${v.id} context ${hex(b64(v.context))} key ${v.key}`).toBe(v.subkey);
    }
  });

  it.skip(`ids above ${maxId} (${vectors.filter((v: any) => !v.usable).length} vectors)`);
  it.skip(
    `contexts that aren't valid UTF-8 (${vectors.filter((v: any) => v.usable && v.contextString === null).length} more vectors)`
  );
});

describe("aead", () => {
  const vectors = loadPrimitives("aead");

  it("seal", () => {
    for (const v of vectors.seal) {
      const key = b64(v.key);
      const nonce = b64(v.nonce);
      const msg = pattern(v.msg_len, MSG_TAG);
      const additional = ad(v.ad_len);
      const label = `msg length ${v.msg_len} ad length ${v.ad_len}`;
      const cipher = concat(
        nonce,
        sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(msg, additional, null, nonce, key)
      );
      expect.soft(b64Encode(cipher), label).toBe(v.cipher);
      const detached = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt_detached(msg, additional, null, nonce, key);
      expect.soft(b64Encode(detached.mac), `${label}: tag`).toBe(v.tag);
      expect.soft(b64Encode(concat(nonce, detached.ciphertext)), `${label}: detached`).toBe(v.detached);
      expect.soft(hex(aeadOpen(key, b64(v.cipher), additional)), `${label}: open`).toBe(hex(msg));
      expect
        .soft(hex(aeadOpenDetached(key, b64(v.detached), b64(v.tag), additional)), `${label}: open detached`)
        .toBe(hex(msg));
    }
  });

  function aeadOpen(key: Uint8Array, cipher: Uint8Array, additional: Uint8Array | null) {
    return attempt(() =>
      sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
        null,
        cipher.subarray(24),
        additional,
        cipher.subarray(0, 24),
        key
      )
    );
  }

  function aeadOpenDetached(key: Uint8Array, cipher: Uint8Array, tag: Uint8Array, additional: Uint8Array | null) {
    return attempt(() =>
      sodium.crypto_aead_xchacha20poly1305_ietf_decrypt_detached(
        null,
        cipher.subarray(24),
        tag,
        additional,
        cipher.subarray(0, 24),
        key
      )
    );
  }

  it("open and open_detached", () => {
    for (const v of vectors.open) {
      const output = aeadOpen(b64(v.key), b64(v.cipher), ad(v.ad_len));
      expect.soft(output && b64Encode(output), `cipher ${v.cipher} ad length ${v.ad_len}`).toBe(v.output);
    }
    for (const v of vectors.open_detached) {
      const output = aeadOpenDetached(b64(v.key), b64(v.cipher), b64(v.tag), ad(v.ad_len));
      expect.soft(output && b64Encode(output), `cipher ${v.cipher} tag ${v.tag} ad length ${v.ad_len}`).toBe(v.output);
    }
  });
});

describe("secretbox", () => {
  const vectors = loadPrimitives("secretbox");

  function open(key: Uint8Array, cipher: Uint8Array) {
    return attempt(() => sodium.crypto_secretbox_open_easy(cipher.subarray(24), cipher.subarray(0, 24), key));
  }

  it("seal", () => {
    for (const v of vectors.seal) {
      const key = b64(v.key);
      const nonce = b64(v.nonce);
      const msg = pattern(v.msg_len, MSG_TAG);
      const cipher = concat(nonce, sodium.crypto_secretbox_easy(msg, nonce, key));
      expect.soft(b64Encode(cipher), `msg length ${v.msg_len}`).toBe(v.cipher);
      expect.soft(hex(open(key, cipher)), `msg length ${v.msg_len}: open`).toBe(hex(msg));
    }
  });

  it("open", () => {
    for (const v of vectors.open) {
      const output = open(b64(v.key), b64(v.cipher));
      expect.soft(output && b64Encode(output), `cipher ${v.cipher}`).toBe(v.output);
    }
  });
});
