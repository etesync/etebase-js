// Packs etebase as it would be published, and checks that each project in this directory can use it.
// See README.md.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

const here = import.meta.dirname;
const repo = path.join(here, "..");
const { values: options, positionals: only } = parseArgs({
  allowPositionals: true,
  options: { only: { type: "string" }, keep: { type: "boolean" }, tarball: { type: "string" } },
});

const projects = fs
  .readdirSync(here, { withFileTypes: true })
  .filter((x) => x.isDirectory() && x.name !== "shared")
  .map((x) => ({ name: x.name, ...JSON.parse(fs.readFileSync(path.join(here, x.name, "project.json"), "utf8")) }))
  .filter((x) => only.length === 0 || only.includes(x.name))
  .filter((x) => options.only === undefined || options.only === (x.browser ? "browser" : "node"));

function run(cmd, args, cwd) {
  console.log(`$ ${[cmd, ...args].join(" ")}`);
  execFileSync(cmd, args, { cwd, stdio: "inherit", shell: process.platform === "win32" });
}

function readJson(...parts) {
  return JSON.parse(fs.readFileSync(path.join(repo, "test-vectors", ...parts), "utf8"));
}

// The known answers the cases check, taken from the test vectors
function writeData(file) {
  const recording = path.join("recordings", "rust-0.6-sodiumoxide");
  const scenario = readJson(recording, "scenario.json");
  const session = readJson(recording, "sessions.json").find((x) => x.user === "alice");
  const caches = readJson(recording, "caches-etebase-js.json");
  const collection = scenario.collections.find((x) => x.name === "calendar");
  const item = collection.items[0];
  const cache = (kind) =>
    caches.find((x) => x.user === "alice" && x.kind === kind && x.collection_uid === collection.uid && x.with_content)
      .data;
  const fingerprint = readJson("primitives", "fingerprint.json").fingerprints[0];
  const data = {
    argon2: readJson("primitives", "argon2.json").derive_key.find((x) => x.password !== ""),
    fingerprint: { input: fingerprint.input, output: fingerprint.fingerprint },
    account: {
      saved: session.saved,
      encryptionKey: session.encryption_key,
      pubkey: scenario.users.alice.pubkey,
      collection: {
        cache: cache("collection"),
        ...collection.meta,
        type: collection.type,
        content: collection.content,
      },
      item: { cache: cache("item"), name: item.meta.name, content: item.content },
    },
  };
  fs.writeFileSync(file, `export default ${JSON.stringify(data, null, 2)};\n`);
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), "etebase-ecosystem-"));
const shared = path.join(work, "shared");
fs.cpSync(path.join(here, "shared"), shared, { recursive: true });
writeData(path.join(shared, "data.mjs"));
// npm 10 runs the prepare script on pack despite --ignore-scripts, so with older Node versions, pack beforehand
let tarball = options.tarball && path.resolve(options.tarball);
if (!tarball) {
  run("npm", ["pack", "--ignore-scripts", "--pack-destination", work], repo);
  tarball = path.join(
    work,
    fs.readdirSync(work).find((x) => x.endsWith(".tgz"))
  );
}

const failed = [];
for (const project of projects) {
  console.log(`\n=== ${project.name}: ${project.description}`);
  const dir = path.join(work, project.name);
  fs.cpSync(path.join(here, project.name), dir, { recursive: true });
  fs.cpSync(shared, path.join(dir, "shared"), { recursive: true });
  try {
    run("npm", ["install", "--no-audit", "--no-fund", "--no-save", tarball], dir);
    for (const [cmd, ...args] of project.steps) {
      run(cmd, args, dir);
    }
    console.log(`=== ${project.name}: passed`);
  } catch {
    console.log(`=== ${project.name}: FAILED`);
    failed.push(project.name);
  }
}

if (options.keep || failed.length > 0) {
  console.log(`\nThe projects are in ${work}`);
} else {
  fs.rmSync(work, { recursive: true });
}
console.log(failed.length === 0 ? `\nAll ${projects.length} passed` : `\nFailed: ${failed.join(", ")}`);
process.exit(failed.length === 0 ? 0 : 1);
