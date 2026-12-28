---
"@osuki-dev/react-native-ssh": patch
---

Security: update russh from 0.64.1 to 0.67.1 and refresh all Rust dependencies. Fixes unbounded client memory growth via `EXT_INFO` packets (GHSA-4p9f-7p9m-5vfg) and channel writes stalling forever on a zero maximum packet size (GHSA-fw5c-8223-6h42), plus the client-side advisories fixed upstream since. A server that presents a different host key when re-keying is now disconnected, and channels opened by the server are rejected. No API changes.
