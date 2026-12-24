import { defineConfig, type UserConfig } from "tsdown";

const common = {
  entry: ["src/Etebase.ts"],
  target: "es2018",
  sourcemap: true,
} satisfies UserConfig;

export default defineConfig([
  {
    ...common,
    format: ["esm", "cjs"],
    platform: "neutral",
    dts: true,
    outExtensions: ({ format }) => (format === "cjs" ? { js: ".js", dts: ".d.ts" } : { js: ".mjs", dts: ".d.mts" }),
  },
  {
    // Self-contained bundle for use directly in the browser
    ...common,
    format: "umd",
    globalName: "Etebase",
    platform: "browser",
    outDir: "dist/umd",
    outputOptions: { entryFileNames: "Etebase.js" },
    // Only used by libsodium when running on node
    inputOptions: { resolve: { alias: { path: false, fs: false, crypto: false } } },
    minify: true,
    dts: false,
    deps: { alwaysBundle: [/.*/], onlyBundle: false },
  },
]);
