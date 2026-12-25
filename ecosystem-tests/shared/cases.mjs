// The checks every project runs against the packed library. It takes the library as an argument, so that each
// project can load it its own way (import, require, a bundler, a <script> tag), and uses no node built-ins.
// `data` is shared/data.mjs, which run.mjs writes from the test vectors.

function assertEqual(actual, expected, message) {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

const cases = {
  "exports are present": (Etebase) => {
    for (const name of ["Account", "deriveKey", "getPrettyFingerprint", "toBase64", "fromBase64", "randomBytes"]) {
      assertEqual(typeof Etebase[name], "function", `typeof ${name}`);
    }
    assertEqual(new Etebase.EncryptionError("x") instanceof Error, true, "EncryptionError is an Error");
  },

  "random bytes": (Etebase) => {
    const bytes = Etebase.randomBytes(100_000);
    assertEqual(bytes.length, 100_000, "length");
    assertEqual(
      bytes.some((x) => x !== 0),
      true,
      "not all zero"
    );
  },

  "argon2id key derivation": async (Etebase, data) => {
    const key = await Etebase.deriveKey(Etebase.fromBase64(data.argon2.salt), data.argon2.password);
    assertEqual(Etebase.toBase64(key), data.argon2.key, "key");
  },

  fingerprint: (Etebase, data) => {
    assertEqual(
      Etebase.getPrettyFingerprint(Etebase.fromBase64(data.fingerprint.input)),
      data.fingerprint.output,
      "fingerprint"
    );
  },

  "restore an account and load its caches": async (Etebase, data) => {
    const { account: expected } = data;
    const account = await Etebase.Account.restore(expected.saved, Etebase.fromBase64(expected.encryptionKey));
    assertEqual(Etebase.toBase64(account.getInvitationManager().pubkey), expected.pubkey, "identity public key");

    const colMgr = account.getCollectionManager();
    const col = colMgr.cacheLoad(Etebase.fromBase64(expected.collection.cache));
    assertEqual(col.getCollectionType(), expected.collection.type, "collection type");
    assertEqual(col.getMeta().name, expected.collection.name, "collection name");
    assertEqual(Etebase.toBase64(await col.getContent()), expected.collection.content, "collection content");

    const item = colMgr.getItemManager(col).cacheLoad(Etebase.fromBase64(expected.item.cache));
    assertEqual(item.getMeta().name, expected.item.name, "item name");
    assertEqual(Etebase.toBase64(await item.getContent()), expected.item.content, "item content");
  },
};

// Runs every case, logs the results, and throws if any failed
export async function runCases(Etebase, data) {
  await Etebase.ready;
  const failed = [];
  for (const [name, run] of Object.entries(cases)) {
    const start = Date.now();
    try {
      await run(Etebase, data);
      console.log(`ok - ${name} (${Math.round(Date.now() - start)} ms)`);
    } catch (e) {
      console.log(`not ok - ${name}: ${e?.stack ?? e}`);
      failed.push(name);
    }
  }
  if (failed.length > 0) {
    throw new Error(`Failed: ${failed.join(", ")}`);
  }
}
