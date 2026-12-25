const Etebase = require("etebase");

(async () => {
  const { runCases } = await import("./shared/cases.mjs");
  const { default: data } = await import("./shared/data.mjs");
  await runCases(Etebase, data);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
