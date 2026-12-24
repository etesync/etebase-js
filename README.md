<p align="center">
  <img width="120" src="https://raw.githubusercontent.com/etesync/etesync-web/master/src/images/logo.svg" />
  <h1 align="center">Etebase - your end-to-end encrypted backend</h1>
</p>

The Etebase TypeScript client API for the web, node and react-native!

[![GitHub tag](https://img.shields.io/github/tag/etesync/etebase-js.svg)](https://github.com/etesync/etebase-js/tags)
[![NPM version](https://img.shields.io/npm/v/etebase.svg)](https://www.npmjs.com/package/etebase)
[![Publish](https://github.com/etesync/etebase-js/actions/workflows/publish.yml/badge.svg)](https://github.com/etesync/etebase-js/actions/workflows/publish.yml)
[![Chat with us](https://img.shields.io/badge/chat-IRC%20|%20Matrix%20|%20Web-blue.svg)](https://www.etebase.com/community-chat/)

# What is it?

Etebase is an end-to-end encrypted backend as a service. Think Firebase,
but encrypted in a way that only your users can access their data.

Etebase makes it easy to build end-to-end encrypted applications by taking
care of the encryption and its related challenges. It is fully
[open-source](./LICENSE) (clients and server) so anyone can review,
audit or contribute to its development!

# Using Etebase in your project

This repository is the JavaScript/TypeScript library for communication with
an [Etebase server](https://github.com/etesync/server) (there also exists
libraries for Python, Java, Kotlin, C/C++ and Rust).
See https://docs.etebase.com/installation for details on how to install the
library and dependencies.

etebase is an ES module. It works with bundlers, React Native and node 20.19, 22.12 or newer, where
CommonJS code can `require()` it too. For a `<script>` tag without a bundler, use `dist/umd/Etebase.js`,
which defines the `Etebase` global.

The following is a minimal example of how to change the Etebase password.

```typescript
import * as Etebase from "etebase";
const etebase = await Etebase.Account.login("username", "password");
await etebase.changePassword("new password");
await etebase.logout();
```

There are more examples in the Guides section at https://docs.etebase.com/.

# Examples of projects that use Etebase

- [EteSync Notes](https://github.com/etesync/etesync-notes) - A secure,
  end-to-end encrypted, and privacy-respecting notes mobile application.
- [EteSync Web](https://github.com/etesync/etesync-web) - A secure,
  end-to-end encrypted, and privacy-respecting notes web frontend application.
- [EteSync DAV](https://github.com/etesync/etesync-dav) - Provides a local
  CalDAV and CardDAV server that acts as an EteSync compatibility layer/adapter
  for clients such as Thunderbird, Outlook and Apple Contacts to connect with
  EteSync.

# Building Etebase

```shell
git clone https://github.com/etesync/etebase-js
cd etebase-js
git submodule update --init
npm install
npm run build
```

Running tests requires a (test) [Etebase server](https://github.com/etesync/server)
running, defaulting to `http://localhost:8033`, but can be overridden with the
environment variable `ETEBASE_TEST_API_URL`.

```shell
cd ..
git clone https://github.com/etesync/server
cd server

... # Follow README.md install instructions
... # Build and start a server

cd ../etebase-js
env ETEBASE_TEST_API_URL=http://localhost:8033 npm test
```

Alternatively, run the same test server the CI uses:

```shell
docker run -d -p 3735:3735 etesync/test-server:latest
env ETEBASE_TEST_API_URL=http://localhost:3735 npm test
```

The tests that don't require a server can be run with `npm run test:unit`. They include the
compatibility tests against the shared [test vectors](https://github.com/etesync/etebase-test-vectors)
in `test-vectors/`, which needs `git submodule update --init`.

Linting and formatting use [Biome](https://biomejs.dev): `npm run lint` checks
and `npm run format` fixes. Type check with `npm run typecheck`, and check the
built package's exports and types with `npm run build && npm run check:package`.

# Releasing

Releases are published to npm by the `publish.yml` GitHub workflow using
[trusted publishing](https://docs.npmjs.com/trusted-publishers). To release,
update the version and `ChangeLog.md`, and then push a matching `v*` tag.
