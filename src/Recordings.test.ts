import { describe, expect, it } from "vitest";
import * as Etebase from "./Etebase";
import { bufferUnpad, fromBase64 } from "./Helpers";
import { PrefetchOption } from "./OnlineManagers";
import {
  b64,
  b64Encode,
  type ItemMetadataSpec,
  loadRecordings,
  type Recording,
  replay,
  type Scenario,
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

async function checkCollection(sc: Scenario, user: string, col: Etebase.Collection, context: string) {
  const spec = findCollection(sc, col.uid);
  const label = `${context}: collection ${spec.name}`;
  expect.soft(col.verify(), label).toBe(true);
  expect.soft(col.getCollectionType(), `${label}: type`).toBe(spec.type);
  expect.soft(knownMeta(col.getMeta()), `${label}: meta`).toEqual(spec.meta);
  expect.soft(b64Encode(metaRaw(col.item)), `${label}: raw meta`).toBe(spec.meta_raw);
  expect.soft(b64Encode(await col.getContent()), `${label}: content`).toBe(spec.content);
  expect.soft(col.isDeleted, `${label}: deleted`).toBe(spec.deleted);
  expect.soft(accessLevelName(col.accessLevel), `${label}: access level`).toBe(spec.access[user]);
  const item = col.item;
  expect.soft(item.uid, `${label}: item uid`).toBe(col.uid);
  expect.soft(b64Encode(metaRaw(item)), `${label}: item raw meta`).toBe(spec.meta_raw);
  expect.soft(b64Encode(await item.getContent()), `${label}: item content`).toBe(spec.content);
}

async function checkItem(sc: Scenario, item: Etebase.Item, context: string) {
  const spec = findItem(sc, item.uid);
  const label = `${context}: item ${spec.name}`;
  expect.soft(item.verify(), label).toBe(true);
  expect.soft(b64Encode(metaRaw(item)), `${label}: raw meta`).toBe(spec.meta_raw);
  if (spec.meta !== null) {
    expect.soft(knownMeta(item.getMeta()), `${label}: meta`).toEqual(spec.meta);
  }
  expect.soft(item.isMissingContent, `${label}: missing content`).toBe(false);
  if (!item.isMissingContent) {
    expect.soft(b64Encode(await item.getContent()), `${label}: content`).toBe(spec.content);
  }
  expect.soft(item.isDeleted, `${label}: deleted`).toBe(spec.deleted);
  if (spec.chunks !== undefined) {
    expect.soft(item.encryptedItem.__getPendingChunks().length, `${label}: chunks`).toBe(spec.chunks);
  }
}

async function readAccount(sc: Scenario, user: string, account: Etebase.Account, context: string) {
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
}

const recordings: Recording[] = loadRecordings();

it("there are recordings", () => {
  expect(recordings.length).toBeGreaterThan(0);
});

for (const rec of recordings) {
  describe(rec.name, () => {
    for (const [user, spec] of Object.entries(rec.scenario.users)) {
      it(`login and read: ${user}`, async () => {
        await Etebase.ready;
        const server = await replay(rec.exchanges);
        try {
          const account = await Etebase.Account.login(spec.username, spec.password, server.url);
          await readAccount(rec.scenario, user, account, user);
        } finally {
          await server.close();
          expect.soft(server.unmatched, "requests that matched no recorded exchange").toEqual([]);
        }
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
        const caches = rec.caches.filter((x) => x.user === session.user);
        expect(caches.length, `${context}: cached objects`).toBeGreaterThan(0);
        for (const cached of caches) {
          const label = `${context}: cached ${cached.kind} in ${cached.collection_uid}${cached.with_content ? " with content" : ""}`;
          if (cached.kind === "collection") {
            const col = colMgr.cacheLoad(b64(cached.data));
            expect.soft(col.uid, `${label}: uid`).toBe(cached.collection_uid);
            await checkCollection(sc, session.user, col, label);
            cols.set(col.uid, col);
          } else {
            const col = cols.get(cached.collection_uid);
            expect(col, `${label}: its collection comes earlier`).toBeDefined();
            const item = colMgr.getItemManager(col!).cacheLoad(b64(cached.data));
            await checkItem(sc, item, label);
          }
        }
      });
    }
  });
}
