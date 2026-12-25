# Ecosystem tests

These check that the package works as published, for each way people use it: Node.js through `import` and
`require()`, TypeScript, a browser bundler, and the UMD bundle in a `<script>` tag.

`run.mjs` packs the library with `npm pack`, copies each project to a temporary directory, installs the tarball
there, and runs the project's steps. Every project runs the same checks, from `shared/cases.mjs`, with known
answers that `run.mjs` takes from the [test vectors](../test-vectors). They need no server.

Inspired by the ecosystem tests of [standard-webhooks](https://github.com/standard-webhooks/spec).

## Running

Build first, and check out the test vectors (`git submodule update --init`):

```sh
npm run build
npm run test:ecosystem                    # every project
npm run test:ecosystem -- node-esm        # only some projects
npm run test:ecosystem -- --only node     # only the Node.js projects (or --only browser)
npm run test:ecosystem -- --keep          # keep the temporary copies (failed runs always do)
npm run test:ecosystem -- --tarball x.tgz # test a tarball packed beforehand
```

npm 10, which comes with Node.js 20, runs the build when packing, and the build needs a newer Node.js, so CI
packs with Node.js 24 and passes `--tarball` when testing older versions.

The browser projects download a headless Chromium through playwright-core. On Linux it needs system libraries:
`npx playwright-core install-deps chromium` installs them.

## Adding a project

Create a directory with a `package.json` (pin any dependencies, and don't list `etebase`: `run.mjs` installs the
tarball) and a `project.json`:

```json
{
  "description": "What this project covers",
  "browser": false,
  "steps": [["node", "index.mjs"]]
}
```

The project gets a copy of `shared/`. Run the checks with `runCases(Etebase, data)` from `shared/cases.mjs`, with
`data` from `shared/data.mjs`, or in a page with `report(Etebase)` from `shared/report.mjs`.
