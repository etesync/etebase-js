import * as Etebase from "etebase";
// @ts-expect-error: plain JavaScript, without types
import { runCases } from "./shared/cases.mjs";
// @ts-expect-error: plain JavaScript, without types
import data from "./shared/data.mjs";

const deriveKey: (salt: Uint8Array, password: string) => Promise<Uint8Array> = Etebase.deriveKey;
const restore: (saved: string, key?: Uint8Array) => Promise<Etebase.Account> = Etebase.Account.restore;
const error: Error = new Etebase.EncryptionError("message");
void [deriveKey, restore, error];

await runCases(Etebase, data);
