import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";

export const vectorsDir = join(import.meta.dirname, "..", "test-vectors");

export const MSG_TAG = 1;
export const AD_TAG = 2;
export const SALT_TAG = 3;
export const KEY_TAG = 5;

export function pattern(len: number, tag: number): Uint8Array {
  let state = (0x9e3779b9 ^ Math.imul(tag, 0x85ebca6b)) >>> 0;
  const ret = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    state = (state ^ (state << 13)) >>> 0;
    state = (state ^ (state >>> 17)) >>> 0;
    state = (state ^ (state << 5)) >>> 0;
    ret[i] = state >>> 24;
  }
  return ret;
}

// Decoded independently of the code under test, which has its own base64 vectors
export function b64(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "base64url"));
}

export function b64Encode(buf: Uint8Array): string {
  return Buffer.from(buf).toString("base64url");
}

function readJson<T>(path: string): T {
  let data: string;
  try {
    data = readFileSync(path, "utf8");
  } catch (e) {
    throw new Error(`${path}: ${e} (is the submodule checked out? Run git submodule update --init)`);
  }
  return JSON.parse(data) as T;
}

export function loadPrimitives<T = any>(name: string): T {
  return readJson(join(vectorsDir, "primitives", `${name}.json`));
}

export interface Exchange {
  method: string;
  path: string;
  auth: string;
  body: string;
  status: number;
  response: string;
}

export type AccessLevelName = "Admin" | "ReadWrite" | "ReadOnly";

export interface ItemMetadataSpec {
  type?: string;
  name?: string;
  mtime?: number;
  description?: string;
  color?: string;
}

export interface RevisionSpec {
  meta_raw: string;
  content: string;
  deleted: boolean;
}

export interface ItemSpec extends RevisionSpec {
  name: string;
  uid: string;
  author: string;
  meta: ItemMetadataSpec | null;
  revisions?: RevisionSpec[];
  chunks?: number;
}

export interface CollectionSpec extends RevisionSpec {
  name: string;
  uid: string;
  type: string;
  owner: string;
  access: Record<string, AccessLevelName>;
  meta: ItemMetadataSpec;
  items: ItemSpec[];
}

export interface Scenario {
  generated_by: string;
  collection_types: string[];
  users: Record<string, { username: string; password: string; pubkey: string }>;
  invitations: { collection: string; from: string; to: string; access_level: AccessLevelName }[];
  collections: CollectionSpec[];
}

export interface Recording {
  name: string;
  scenario: Scenario;
  sessions: { user: string; encryption_key: string | null; saved: string }[];
  caches: Cached[];
  jsCaches: Cached[] | null;
  exchanges: Exchange[];
}

export interface Cached {
  user: string;
  kind: "collection" | "item";
  collection_uid: string;
  with_content: boolean;
  data: string;
}

export function jsCachesPath(recording: string): string {
  return join(vectorsDir, "recordings", recording, "caches-etebase-js.json");
}

export function writeJson(path: string, value: unknown) {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
}

export function loadRecordings(): Recording[] {
  const dir = join(vectorsDir, "recordings");
  let names: string[];
  try {
    names = readdirSync(dir, { withFileTypes: true })
      .filter((x) => x.isDirectory())
      .map((x) => x.name)
      .sort();
  } catch (e) {
    throw new Error(`${dir}: ${e} (is the submodule checked out? Run git submodule update --init)`);
  }
  return names.map((name) => ({
    name,
    scenario: readJson(join(dir, name, "scenario.json")),
    sessions: readJson(join(dir, name, "sessions.json")),
    caches: readJson(join(dir, name, "caches.json")),
    jsCaches: existsSync(jsCachesPath(name)) ? readJson(jsCachesPath(name)) : null,
    exchanges: readJson(join(dir, name, "http.json")),
  }));
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

export interface Replay {
  url: string;
  unmatched: string[];
  close(): Promise<void>;
}

export async function replay(exchanges: Exchange[]): Promise<Replay> {
  const remaining = exchanges.map((x) => ({ ...x, bodyBytes: b64(x.body) }));
  const unmatched: string[] = [];
  const server = createServer(async (req, res) => {
    const body = await readBody(req);
    const method = req.method ?? "";
    const path = req.url ?? "";
    const auth = req.headers.authorization ?? "";
    const sameRequest = (x: (typeof remaining)[number]) => x.method === method && x.path === path && x.auth === auth;
    let index = remaining.findIndex((x) => sameRequest(x) && Buffer.compare(x.bodyBytes, body) === 0);
    if (index === -1 && path.endsWith("/accept/")) {
      index = remaining.findIndex(sameRequest);
    }
    if (index === -1) {
      const message = `No recorded exchange for ${method} ${path} with auth ${JSON.stringify(auth)} and body ${b64Encode(body)}`;
      unmatched.push(message);
      res.writeHead(500, { "Content-Type": "text/plain" }).end(message);
      return;
    }
    const [exchange] = remaining.splice(index, 1);
    res.writeHead(exchange.status, { "Content-Type": "application/msgpack" }).end(b64(exchange.response));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/`,
    unmatched,
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((e) => (e ? reject(e) : resolve()));
      }),
  };
}
