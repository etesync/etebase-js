// Serves a directory over HTTP, opens its index.html in headless Chromium, and waits for the page to report its
// result (see report.mjs). Exits non-zero if the page fails. Adapted from the ecosystem tests of
// standard-webhooks (https://github.com/standard-webhooks/spec).
//
// Usage: node shared/browser.mjs <dir>

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { chromium } from "playwright-core";

const types = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".mjs": "text/javascript",
  ".wasm": "application/wasm",
  ".map": "application/json",
};

const root = path.resolve(process.argv[2] ?? ".");
const server = http.createServer((req, res) => {
  const urlPath = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
  const file = path.join(root, urlPath === "/" ? "index.html" : urlPath);
  if (!file.startsWith(root) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { "content-type": types[path.extname(file)] ?? "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

const browser = await chromium.launch();
let passed = false;
try {
  const page = await browser.newPage();
  page.on("console", (msg) => console.log(`[browser] ${msg.text()}`));
  page.on("pageerror", (e) => console.log(`[browser] uncaught: ${e.stack ?? e}`));
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  const result = await page.waitForFunction(() => window.__result, null, { timeout: 120_000 });
  passed = (await result.jsonValue()).passed;
} catch (e) {
  console.log(`[browser] ${e.stack ?? e}`);
} finally {
  await browser.close();
  server.close();
}
process.exit(passed ? 0 : 1);
