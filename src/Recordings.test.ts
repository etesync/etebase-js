import { describe, expect, it } from "vitest";
import * as Etebase from "./Etebase";
import { bufferUnpad, fromBase64 } from "./Helpers";
import { PrefetchOption } from "./OnlineManagers";
import {
  b64,
  b64Encode,
  type Cached,
  type ItemMetadataSpec,
  jsCachesPath,
  loadRecordings,
  type Recording,
  replay,
  type Scenario,
  writeJson,
} from "./TestVectors";

const metaFields = ["type", "name", "mtime", "description", "color"] as const;

function knownMeta(meta: Record<string, unknown>): ItemMetadataSpec {
  const ret: Record<string, unknown> = {};
  for (const field of metaFields) {
    if (meta[field] !== undefined && meta[field] !== null) {
      ret[field] = meta[field];
    }
  }
  return ret;
}

// etebase-js has no public way to get the raw metadata: this is EncryptedRevision.getMeta() without the decoding
function metaRaw(item: Etebase.Item): Uint8Array {
  const encryptedItem = item.encryptedItem as any;
  const revision = encryptedItem.content;
  const cryptoManager = (item as any).cryptoManager;
  const adHash = revision.calculateAdHash(cryptoManager, encryptedItem.getAdditionalMacData());
  return bufferUnpad(cryptoManager.decryptDetached(revision.meta, fromBase64(revision.uid), adHash));
}

function accessLevelName(level: Etebase.CollectionAccessLevel): string {
  return Etebase.CollectionAccessLevel[level];
}

function sorted(uids: string[]): string[] {
  return [...uids].sort();
}

function findCollection(sc: Scenario, uid: string) {
  const ret = sc.collections.find((x) => x.uid === uid);
  if (!ret) {
    throw new Error(`Unknown collection ${uid}`);
  }
  return ret;
}

function findItem(sc: Scenario, uid: string) {
  const ret = sc.collections.flatMap((x) => x.items).find((x) => x.uid === uid);
  if (!ret) {
    throw new Error(`Unknown item ${uid}`);
  }
  return ret;
}

async function checkCollection(
  sc: Scenario,
  user: string,
  col: Etebase.Collection,
  context: string,
  mayMissContent = false
) {
  const spec = findCollection(sc, col.uid);
  const label = `${context}: collection ${spec.name}`;
  expect.soft(col.verify(), label).toBe(true);
  expect.soft(col.getCollectionType(), `${label}: type`).toBe(spec.type);
  expect.soft(knownMeta(col.getMeta()), `${label}: meta`).toEqual(spec.meta);
  expect.soft(b64Encode(metaRaw(col.item)), `${label}: raw meta`).toBe(spec.meta_raw);
  const hasContent = !(mayMissContent && col.item.isMissingContent);
  if (hasContent) {
    expect.soft(b64Encode(await col.getContent()), `${label}: content`).toBe(spec.content);
  }
  expect.soft(col.isDeleted, `${label}: deleted`).toBe(spec.deleted);
  expect.soft(accessLevelName(col.accessLevel), `${label}: access level`).toBe(spec.access[user]);
  const item = col.item;
  expect.soft(item.uid, `${label}: item uid`).toBe(col.uid);
  expect.soft(b64Encode(metaRaw(item)), `${label}: item raw meta`).toBe(spec.meta_raw);
  if (hasContent) {
    expect.soft(b64Encode(await item.getContent()), `${label}: item content`).toBe(spec.content);
  }
}

async function checkItem(sc: Scenario, item: Etebase.Item, context: string, mayMissContent = false) {
  const spec = findItem(sc, item.uid);
  const label = `${context}: item ${spec.name}`;
  expect.soft(item.verify(), label).toBe(true);
  expect.soft(b64Encode(metaRaw(item)), `${label}: raw meta`).toBe(spec.meta_raw);
  if (spec.meta !== null) {
    expect.soft(knownMeta(item.getMeta()), `${label}: meta`).toEqual(spec.meta);
  }
  if (!mayMissContent) {
    expect.soft(item.isMissingContent, `${label}: missing content`).toBe(false);
  }
  if (!item.isMissingContent) {
    expect.soft(b64Encode(await item.getContent()), `${label}: content`).toBe(spec.content);
  }
  expect.soft(item.isDeleted, `${label}: deleted`).toBe(spec.deleted);
  if (spec.chunks !== undefined) {
    expect.soft(item.encryptedItem.__getPendingChunks().length, `${label}: chunks`).toBe(spec.chunks);
  }
}

type Read = [Etebase.Collection, Etebase.Item[]][];

async function readAccount(sc: Scenario, user: string, account: Etebase.Account, context: string): Promise<Read> {
  const read: Read = [];
  const colMgr = account.getCollectionManager();
  const invitationMgr = account.getInvitationManager();
  expect.soft(b64Encode(invitationMgr.pubkey), `${context}: identity public key`).toBe(sc.users[user].pubkey);

  const incoming = await invitationMgr.listIncoming();
  const expected = sc.invitations.filter((x) => x.to === user);
  expect.soft(incoming.data.length, `${context}: invitations`).toBe(expected.length);
  for (const invitation of incoming.data) {
    const collection = findCollection(sc, invitation.collection).name;
    const spec = expected.find((x) => x.collection === collection);
    expect(spec, `${context}: unexpected invitation to ${collection}`).toBeDefined();
    const from = sc.users[spec!.from];
    const label = `${context}: invitation to ${collection}`;
    expect.soft(accessLevelName(invitation.accessLevel), `${label}: access level`).toBe(spec!.access_level);
    expect.soft(invitation.fromUsername, `${label}: sender username`).toBe(from.username);
    expect.soft(b64Encode(invitation.fromPubkey), `${label}: sender public key`).toBe(from.pubkey);
    await invitationMgr.accept(invitation);
  }

  const visible = sc.collections.filter((x) => user in x.access);
  const listed = await colMgr.list(sc.collection_types);
  for (const col of listed.data) {
    await checkCollection(sc, user, col, `${context}: list`);
  }
  expect
    .soft(sorted(listed.data.map((x) => x.uid)), `${context}: listed collections`)
    .toEqual(sorted(visible.map((x) => x.uid)));

  for (const spec of visible) {
    const col = await colMgr.fetch(spec.uid);
    await checkCollection(sc, user, col, `${context}: fetch`);
    const readItems: Etebase.Item[] = [];
    read.push([col, readItems]);
    if (spec.deleted) {
      continue;
    }
    const itemMgr = colMgr.getItemManager(col);
    const items = await itemMgr.list();
    for (const item of items.data) {
      await checkItem(sc, item, `${context}: list`);
    }
    expect
      .soft(sorted(items.data.map((x) => x.uid)), `${context}: items of ${spec.name}`)
      .toEqual(sorted(spec.items.map((x) => x.uid)));

    const prefetched = await itemMgr.list({ prefetch: PrefetchOption.Medium });
    for (const item of prefetched.data) {
      if (item.isMissingContent) {
        await itemMgr.downloadContent(item);
      }
      await checkItem(sc, item, `${context}: medium prefetch`);
      readItems.push(item);
    }

    for (const item of items.data) {
      const itemSpec = findItem(sc, item.uid);
      if (itemSpec.revisions === undefined) {
        continue;
      }
      const revisions = await itemMgr.itemRevisions(item);
      const actual = [];
      for (const revision of revisions.data) {
        actual.push({
          meta_raw: b64Encode(metaRaw(revision)),
          content: b64Encode(await revision.getContent()),
          deleted: revision.isDeleted,
        });
      }
      expect.soft(actual, `${context}: revisions of ${itemSpec.name}`).toEqual(itemSpec.revisions);
    }
  }
  return read;
}

// The same objects as etebase-rs's generator saves: every collection, and the items of the collections the user owns
function saveCaches(sc: Scenario, user: string, account: Etebase.Account, read: Read): Cached[] {
  const colMgr = account.getCollectionManager();
  const ret: Cached[] = [];
  const add = (
    kind: Cached["kind"],
    col: Etebase.Collection,
    save: (options: { saveContent: boolean }) => Uint8Array
  ) => {
    const without = b64Encode(save({ saveContent: false }));
    const withContent = b64Encode(save({ saveContent: true }));
    ret.push({ user, kind, collection_uid: col.uid, with_content: false, data: without });
    if (withContent !== without) {
      ret.push({ user, kind, collection_uid: col.uid, with_content: true, data: withContent });
    }
  };
  for (const [col, items] of read) {
    add("collection", col, (options) => colMgr.cacheSave(col, options));
    if (findCollection(sc, col.uid).owner !== user) {
      continue;
    }
    const itemMgr = colMgr.getItemManager(col);
    for (const item of items) {
      add("item", col, (options) => itemMgr.cacheSave(item, options));
    }
  }
  return ret;
}

async function login(rec: Recording, user: string, run: (account: Etebase.Account) => Promise<void>) {
  await Etebase.ready;
  const server = await replay(rec.exchanges);
  try {
    await run(
      await Etebase.Account.login(rec.scenario.users[user].username, rec.scenario.users[user].password, server.url)
    );
  } finally {
    await server.close();
    expect.soft(server.unmatched, "requests that matched no recorded exchange").toEqual([]);
  }
}

const recordings: Recording[] = loadRecordings();

// Each library has its own cache format, so only load the caches etebase-js saved: those in caches-etebase-js.json,
// and caches.json of recordings etebase-js made
function cachesInJsFormat(rec: Recording): Cached[] {
  return [...(rec.name.startsWith("js-") ? rec.caches : []), ...(rec.jsCaches ?? [])];
}

// Writes caches-etebase-js.json for every recording, from what etebase-js reads back from it
describe.runIf(process.env.ETEBASE_WRITE_CACHES)("write caches-etebase-js.json", () => {
  for (const rec of recordings) {
    it(rec.name, async () => {
      const caches: Cached[] = [];
      for (const session of rec.sessions) {
        await login(rec, session.user, async (account) => {
          const read = await readAccount(rec.scenario, session.user, account, session.user);
          caches.push(...saveCaches(rec.scenario, session.user, account, read));
        });
      }
      writeJson(jsCachesPath(rec.name), caches);
    }, 120_000);
  }
});

it("there are recordings", () => {
  expect(recordings.length).toBeGreaterThan(0);
});

for (const rec of recordings) {
  describe(rec.name, () => {
    for (const user of Object.keys(rec.scenario.users)) {
      it(`login and read: ${user}`, async () => {
        await login(rec, user, async (account) => {
          await readAccount(rec.scenario, user, account, user);
        });
      }, 120_000);
    }

    for (const session of rec.sessions) {
      it(`saved session and caches: ${session.user}`, async () => {
        await Etebase.ready;
        const sc = rec.scenario;
        const encryptionKey = session.encryption_key === null ? undefined : b64(session.encryption_key);
        const account = await Etebase.Account.restore(session.saved, encryptionKey);
        const context = `${session.user} (restored)`;
        expect
          .soft(b64Encode(account.getInvitationManager().pubkey), `${context}: identity public key`)
          .toBe(sc.users[session.user].pubkey);

        const colMgr = account.getCollectionManager();
        const cols = new Map<string, Etebase.Collection>();
        const caches = cachesInJsFormat(rec).filter((x) => x.user === session.user);
        expect(caches.length, `${context}: cached objects`).toBeGreaterThan(0);
        for (const cached of caches) {
          const label = `${context}: cached ${cached.kind} in ${cached.collection_uid}${cached.with_content ? " with content" : ""}`;
          if (cached.kind === "collection") {
            const col = colMgr.cacheLoad(b64(cached.data));
            expect.soft(col.uid, `${label}: uid`).toBe(cached.collection_uid);
            await checkCollection(sc, session.user, col, label, !cached.with_content);
            cols.set(col.uid, col);
          } else {
            const col = cols.get(cached.collection_uid);
            expect(col, `${label}: its collection comes earlier`).toBeDefined();
            const item = colMgr.getItemManager(col!).cacheLoad(b64(cached.data));
            await checkItem(sc, item, label, !cached.with_content);
          }
        }
      });
    }
  });
}
