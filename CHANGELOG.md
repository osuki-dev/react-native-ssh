# @osuki-dev/react-native-ssh

## 0.3.2

### Patch Changes

- [#9](https://github.com/osuki-dev/react-native-ssh/pull/9) [`ce5aefd`](https://github.com/osuki-dev/react-native-ssh/commit/ce5aefd60eae39b3ff42a4efebe32d7cfa4249e9) Thanks [@ryuhzk](https://github.com/ryuhzk)! - Security: update russh from 0.64.1 to 0.67.1 and refresh all Rust dependencies. Fixes unbounded client memory growth via `EXT_INFO` packets (GHSA-4p9f-7p9m-5vfg) and channel writes stalling forever on a zero maximum packet size (GHSA-fw5c-8223-6h42), plus the client-side advisories fixed upstream since. A server that presents a different host key when re-keying is now disconnected, and channels opened by the server are rejected. No API changes.

## 0.3.1

### Patch Changes

- [#6](https://github.com/osuki-dev/react-native-ssh/pull/6) [`1525259`](https://github.com/osuki-dev/react-native-ssh/commit/152525906803740f222193fb784ff5cecacfb7dc) Thanks [@ryuhzk](https://github.com/ryuhzk)! - Update russh to 0.64.1 and refresh compatible Rust dependencies, including upstream security and authentication fixes. Update Nitro Modules/Nitrogen to 0.37.1, which reports native ArrayBuffer memory pressure. Upgrade the example to Expo SDK 58 and align the development toolchain with React Native 0.88.0, React 19.3.0, and TypeScript 6.0.3. Verify password and public-key authentication followed by OTP against the updated SSH server.

## 0.3.0

### Minor Changes

- [#4](https://github.com/osuki-dev/react-native-ssh/pull/4) [`a15a3dd`](https://github.com/osuki-dev/react-native-ssh/commit/a15a3ddaf0a5996f5166f8ec94bf4708ec9e35b8) Thanks [@BANG88](https://github.com/BANG88)! - Plain TCP loopback forwarding: `forwardTcp({ remoteHost, remotePort, localPort?, bindAddress?, maxConnections? }, { onClosed? })` returns the same `SshLocalForward` handle as `conn.forwardLocal`, but pipes each accepted loopback connection straight to `remoteHost:remotePort` over TCP with no SSH involved. It gives a service the device can already reach a `127.0.0.1` address, which is what makes a web view a secure context (WebCodecs, `crypto.subtle`). The listener lives until `close()` or the process ends. Internally the SSH and TCP forwards now share one listener, connection cap and lifecycle behind a small upstream trait; the connection count is released by a drop guard, so a forward closed while tunnels were live no longer reports stale `activeConnections`.

## 0.2.0

### Minor Changes

- [`4044eff`](https://github.com/osuki-dev/react-native-ssh/commit/4044eff4f4fbd2202a23f31e08bfc44e3d7b7e38) Thanks [@BANG88](https://github.com/BANG88)! - Local port forwarding: `conn.forwardLocal({ remoteHost, remotePort, localPort?, bindAddress?, maxConnections? }, { onClosed? })` returns an `SshLocalForward` (`localPort`, `httpUrl`, `isOpen`, `activeConnections`, `close()`). The listener is loopback-only, capped at 64 concurrent tunnelled connections, back-pressured by SSH window flow control, and closes itself when the connection drops. The dev test server gained `direct-tcpip` support (loopback targets) and an HTTP endpoint on `port + 1` for exercising it.

## 0.1.1

### Patch Changes

- [`7512b51`](https://github.com/osuki-dev/react-native-ssh/commit/7512b51a8ec09fa8b071113c795f7e3ae3105148) Thanks [@BANG88](https://github.com/BANG88)! - Republish with the prebuilt Rust archives. `0.1.0` was published from a checkout without them (they are gitignored), so it cannot link on either platform. `npm pack` / `npm publish` now refuse to run when the archives are missing or do not match `cpp/rnssh.h`.

## 0.1.0

### Minor Changes

- [`51c0ce1`](https://github.com/osuki-dev/react-native-ssh/commit/51c0ce113a265d999e510aec76ac1e8a36f2e0be) Thanks [@BANG88](https://github.com/BANG88)! - First release.

  - Connections: password, public key (OpenSSH / PKCS#8 / PKCS#1 / PPK, encrypted or not), keyboard-interactive (including second factors after password or key), `none`; host key verification callback; `hostKeyAlgorithms` to re-offer a pinned key type; `signal` (AbortSignal) to cancel an attempt; keepalives; typed errors.
  - Interactive shells with PTY (write / resize / EOF / close, stdout + stderr, exit code) and one-off `exec` (text or raw bytes).
  - Key generation (Ed25519, ECDSA P-256/P-384, RSA 3072/4096) and inspection.
  - Security posture: modern-only algorithm policy (no SHA-1, no CBC, no compression, RSA ≥ 2048), confirmed channel requests, bounded queues and output, user-decision-aware timeouts, `forbid(unsafe_code)` core, strict lints.
  - Performance: AES-GCM preferred (hardware AES), native output coalescing for bulk transfers, interactive chunks delivered immediately, size-tuned build profile.
  - Prebuilt Rust archives for iOS (device + simulator) and Android (arm64-v8a, x86_64, 16 KB page aligned) shipped in the npm package.

Releases are written here by changesets (see `.changeset/`).
