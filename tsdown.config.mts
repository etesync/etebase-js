import { defineConfig, type UserConfig } from "tsdown";

const common = {
  entry: ["src/Etebase.ts"],
  target: "es2020",
  sourcemap: true,
} satisfies UserConfig;

export default defineConfig([
  {
    ...common,
    format: "esm",
    platform: "neutral",
    dts: true,
    outExtensions: () => ({ js: ".js", dts: ".d.ts" }),
  },
  {
    // Self-contained bundle for use directly in the browser
    ...common,
    format: "umd",
    globalName: "Etebase",
    platform: "browser",
    outDir: "dist/umd",
    outputOptions: { entryFileNames: "Etebase.js" },
    minify: true,
    dts: false,
    deps: { alwaysBundle: [/.*/], onlyBundle: false },
  },
]);
