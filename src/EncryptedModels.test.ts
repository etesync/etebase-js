import { beforeAll, expect, it } from "vitest";
import { ready } from "./Crypto";
import { EncryptedCollectionItem, MinimalCollectionCryptoManager } from "./EncryptedModels";
import { IntegrityError } from "./Exceptions";
import { bufferPad, msgpackEncode, randomBytes, symmetricKeyLength, toBase64 } from "./Helpers";

const ATTEMPTS = 20;

beforeAll(async () => {
  await ready;
});

function parentCryptoManager() {
  return new MinimalCollectionCryptoManager(new Uint8Array(symmetricKeyLength).fill(7));
}

function concat(...parts: Uint8Array[]) {
  const ret = new Uint8Array(parts.reduce((len, part) => len + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    ret.set(part, offset);
    offset += part.length;
  }
  return ret;
}

async function expectRoundTrips(content: Uint8Array) {
  const parent = parentCryptoManager();
  for (let i = 0; i < ATTEMPTS; i++) {
    const item = await EncryptedCollectionItem.create(parent, { type: "test" }, content);
    expect(await item.getContent(item.getCryptoManager(parent))).toEqual(content);
  }
}

it("Repeated chunks round trip", async () => {
  await expectRoundTrips(new Uint8Array(300 * 1024));

  const zeros = new Uint8Array(200 * 1024);
  await expectRoundTrips(concat(randomBytes(100 * 1024), zeros, randomBytes(100 * 1024), zeros));
});

it("Repeated chunks are stored once", async () => {
  const item = await EncryptedCollectionItem.create(
    parentCryptoManager(),
    { type: "test" },
    new Uint8Array(300 * 1024)
  );
  const uids = item.__getPendingChunks().map(([uid]) => uid);
  expect(new Set(uids).size).toEqual(uids.length);
});

it("Distinct chunks round trip", async () => {
  await expectRoundTrips(randomBytes(300 * 1024));
  await expectRoundTrips(new TextEncoder().encode("small"));
  await expectRoundTrips(new Uint8Array());
});

it("Invalid chunk index is an error", async () => {
  const parent = parentCryptoManager();
  const item = await EncryptedCollectionItem.create(parent, { type: "test" }, randomBytes(300 * 1024));
  const cryptoManager = item.getCryptoManager(parent);
  const revision = (item as any).content;
  const chunks: [string, Uint8Array][] = revision.chunks;
  const header = msgpackEncode([[0, chunks.length]]);
  chunks[chunks.length - 1] = [toBase64(cryptoManager.calculateMac(header)), cryptoManager.encrypt(bufferPad(header))];

  await expect(revision.getContent(cryptoManager)).rejects.toThrow(new IntegrityError("Got an invalid chunk index"));
});
