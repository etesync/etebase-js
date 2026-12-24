# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased version

### Added

- `EncryptionError`, thrown when decryption fails or a key is invalid.

### Changed

- Password key derivation (argon2id) uses the fastest implementation available: react-native-sodium on React Native, `node:crypto` on node, WebCrypto where the browser supports Argon2id, and otherwise hash-wasm. This replaces `argon2-webworker`. Empty passwords are rejected.
- The cryptography uses the audited [noble](https://paulmillr.com/noble/) libraries instead of libsodium. Keys, ciphertexts and saved data are unchanged, which the shared Etebase test vectors check. Crypto errors are now `EncryptionError`s.
- etebase is now an ES module only, with no CommonJS build. On node 20.19, 22.12 and newer, CommonJS code can still `require()` it. Requires an ES2020 environment (`BigInt`).

### Deprecated

### Removed

- The `libsodium-wrappers` dependency.
- The CommonJS build. The self-contained UMD bundle for `<script>` tags (`dist/umd/Etebase.js`) stays.

### Fixed

- The login, token refresh and password change signatures cover only the server's host name, without the port, as etebase-rs does and as the server checks.

### Security

## Version 0.44.1 - 2026-12-25

### Changed

- Development tooling: Biome replaces ESLint for linting and formatting, Vitest replaces Jest and Babel, and type checking uses TypeScript 7.
- CI runs lint, type checks, package checks and the full test suite against a test server on every push and pull request, and before publishing.

### Fixed

- Content with repeated chunks (e.g. over 16 KiB of zeros or repeated text) was saved with wrong chunk indices, so reading it threw or returned the chunks in the wrong order. Such content is now saved correctly, and an out-of-range chunk index throws an `IntegrityError`. Content already saved this way by earlier versions cannot be recovered.
- `Account.logout()` now waits for the server to end the session and throws if that fails, instead of leaving the request running with its error unhandled, which could crash node. The local session is cleared either way.
- `CollectionMemberManager.modifyAccessLevel()` failed with an HTTP 400 since 0.44.0, because the built-in `fetch` sends the `patch` method in lowercase, unlike `node-fetch`, and the server rejects it.

## Version 0.44.0 - 2026-12-15

### Added

- Package `exports` map with native ESM, CommonJS and type entry points.

### Changed

- Node 18 or newer is now required.
- The package is now built with tsdown and published as single-file bundles. Deep imports such as `etebase/dist/lib/...` are no longer available, import from `etebase` instead.
- Updated dependencies, most notably `@msgpack/msgpack` to v3 and `ws` to v8.
- Move from yarn to npm for development.
- Releases are now published from GitHub Actions using npm trusted publishing.

### Removed

- The `node-fetch` dependency, the built-in `fetch` is now used on node.

### Fixed

- Fixed decoding of websocket messages when they are delivered as a `Blob`.

## Version 0.43.1 - 2021-08-09

### Fixed

- Fixed failures to init Uint8Array in some cases.

## Version 0.43.0 - 2021-07-07

### Added

- Expose derive key for easy key derivation for users.

## Version 0.42.0 - 2021-01-12

### Added

- Support for websockets.

## Version 0.41.1 - 2021-01-07

### Changed

- Updated `argon2-webworker` dependency.

## Version 0.41.0 - 2021-01-07

Details missing.

## Version 0.40.1 - 2020-11-17

Details missing.

## Version 0.40.0 - 2020-11-11

Details missing.

## Version 0.30.0 - 2020-11-03

Details missing.

## Version 0.21.0 - 2020-10-23

Details missing.

## Version 0.20.0 - 2020-10-15

Details missing.

## Version 0.14.0 - 2020-10-13

Details missing.

## Version 0.13.2 - 2020-10-09

Details missing.

## Version 0.13.1 - 2020-09-29

Details missing.

## Version 0.13.0 - 2020-09-19

Details missing.

## Version 0.12.0 - 2020-09-16

Details missing.

## Version 0.11.0 - 2020-09-07

Details missing.

## Version 0.10.4 - 2020-09-02

Details missing.

## Version 0.10.3 - 2020-09-02

Details missing.

## Version 0.10.2 - 2020-09-02

Details missing.

## Version 0.10.1 - 2020-09-01

Details missing.

## Version 0.10.0 - 2020-09-01

Details missing.

## Version 0.9.5 - 2020-08-31

Details missing.

## Version 0.9.4 - 2020-08-18

Details missing.

## Version 0.9.3 - 2020-08-13

Details missing.

## Version 0.9.2 - 2020-08-10

Details missing.

## Version 0.9.1 - 2020-08-10

Details missing.

## Version 0.9.0 - 2020-08-07

Details missing.

## Version 0.8.0 - 2020-08-07

Details missing.

## Version 0.7.4 - 2020-08-06

Details missing.

## Version 0.7.3 - 2020-08-05

Details missing.

## Version 0.7.2 - 2020-08-05

Details missing.

## Version 0.7.1 - 2020-08-05

Details missing.

## Version 0.7.0 - 2020-08-03

Details missing.

## Version 0.6.1 - 2020-08-02

Details missing.

## Version 0.6.0 - 2020-07-30

Details missing.

## Version 0.5.0 - 2020-07-25

Details missing.

## Version 0.4.0 - 2020-07-23

Details missing.

## Version 0.3.1 - 2020-07-22

Details missing.

## Version 0.3.0 - 2020-07-22

Details missing.

## Version 0.2.0 - 2020-07-19

Details missing.

## Version 0.1.5 - 2020-07-16

Details missing.

## Version 0.1.4 - 2020-07-15

Details missing.

## Version 0.1.3 - 2020-07-08

Details missing.

## Version 0.1.2 - 2020-07-06

Details missing.

## Version 0.1.1 - 2020-06-29

Details missing.

## Version 0.1.0-beta.6 - 2020-06-29

Details missing.

## Version 0.1.0-beta.5 - 2020-06-29

Details missing.

## Version 0.1.0-beta.4 - 2020-06-29

Details missing.

## Version 0.1.0-beta.3 - 2020-06-28

Details missing.

## Version 0.1.0-beta.2 - 2020-06-28

Details missing.

## Version 0.1.0-beta.1 - 2020-06-25

Details missing.

## Version 0.1.0-beta.0 - 2020-06-25

Details missing.

## Version 0.1.0 - 2020-03-13

Details missing.
