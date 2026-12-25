import { runCases } from "./cases.mjs";
import data from "./data.mjs";

// Runs the cases in a page, and sets window.__result for browser.mjs
export async function report(Etebase) {
  try {
    await runCases(Etebase, data);
    window.__result = { passed: true };
  } catch (e) {
    console.log(String(e));
    window.__result = { passed: false };
  }
}
