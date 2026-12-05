# FreeBV Server

Your own library of boardviews, schematics and repair notes. Search it from
inside [FreeBV](https://github.com/MMorokk/FreeBV), share it with your shop,
or with everyone.

> **Status: early development.** The server is being built in the open. Nothing
> here is ready to run yet; this page will get a one-command start as soon as
> there is something to start.

## What it will do

- **Keep whole devices together.** A device holds one or more boardviews, any
  number of PDFs (schematics, datasheets), notes and meter readings.
- **Used only from inside FreeBV.** The server is an API with no web pages.
  Logging in, searching, uploading and running the server (users, invites,
  limits, storage, settings, audit log) all happen in native FreeBV panels.
- **Small and fast.** One Rust binary with SQLite. Files are stored once by
  their BLAKE3 hash and compressed with zstd when that saves space, then sent
  to FreeBV exactly as stored.
- **Your storage.** Local disk, or any S3-compatible bucket (Hetzner, Backblaze
  B2, Cloudflare R2, MinIO, AWS and more).
- **Private or public, your call.** Private, public by invite, public with
  join requests, or open sign-up. Everything is an admin setting.
- **Secure by default.** HTTPS only, Argon2id passwords, hashed session tokens,
  strict size limits and a permission check on every request.

## Layout

| Crate | What it is |
| --- | --- |
| [`freebv-api`](crates/freebv-api) | The wire protocol: requests, replies, roles and limits shared by the app and the server. No I/O. |
| [`freebv-client`](crates/freebv-client) | The client the FreeBV app uses: HTTPS with certificate pinning, hash-checked downloads. |
| [`freebv-srv`](crates/freebv-srv) | The server itself, as a library plus the `freebv-srv` binary. |

## Building

```sh
cargo build --release
cargo test --workspace
```

Needs a recent stable Rust (see `rust-version` in `Cargo.toml`).

## Security

Please report security problems privately, as described in
[SECURITY.md](SECURITY.md).

## Licence

GPL-3.0-or-later, the same as FreeBV. See [LICENSE](LICENSE). The FreeBV
project has no terms of service; each server's operator may publish their own
rules.
