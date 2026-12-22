# FreeBV Server

**Your own library of boardviews, schematics and repair notes.** Keep every
board you work on in one place, open it from inside
[FreeBV](https://github.com/MMorokk/FreeBV) on any bench, and share it with
your shop or with everyone.

> **Status: early alpha.** The server works with current
> [FreeBV releases](https://github.com/MMorokk/FreeBV/releases). Things may
> still change between versions, so keep [backups](docs/backups.md) and
> update when a new version comes out.

## Run it in one minute

```sh
docker run -d --name freebv -p 8443:8443 -v freebv:/data ghcr.io/mmorokk/freebv-srv
docker logs freebv
```

The log shows a **one-time setup token** and the server's **certificate
fingerprint**. In FreeBV choose **Servers → Add**, enter
`https://<this computer's address>:8443`, check the fingerprint matches, and
paste the token to create your admin account. That's it.

No Docker? Download the single program for Linux, Windows, macOS or a
Raspberry Pi from [Releases](https://github.com/MMorokk/FreeBV_SRV/releases)
and run `freebv-srv`. Step-by-step guides: [docs](docs/README.md).

## What you get

- **Whole devices in one place.** Boardviews, any number of PDFs, notes and
  meter readings belong together.
- **Everything happens in FreeBV.** No web pages, no browser. Searching,
  uploading and running the server (users, invites, limits, storage,
  settings, audit log) are native panels in the app.
- **Small and fast.** One program with a built-in database; about 15 MB of
  memory when idle. Files are stored once, compressed when that helps (text
  boardviews shrink 4 to 17 times), and sent to FreeBV exactly as stored.
- **Your storage.** Your own disk, or a cheap S3-compatible bucket: Hetzner,
  Backblaze B2, Cloudflare R2, Wasabi, MinIO, Garage, AWS.
- **Private or public, your call.** Admins decide who can join, who can
  upload, how much private space each person gets, and much more.
- **Secure by default.** HTTPS only, Argon2id passwords, hashed sessions,
  strict size limits, a permission check on every request, and an audit log.

## For developers

| Crate | What it is |
| --- | --- |
| [`freebv-api`](crates/freebv-api) | The wire protocol shared by the app and the server. No I/O. |
| [`freebv-client`](crates/freebv-client) | The client FreeBV uses: certificate pinning, hash-checked downloads. |
| [`freebv-srv`](crates/freebv-srv) | The server, as a library plus the `freebv-srv` program. |

```sh
cargo test --workspace          # all tests, including the permission matrix
cargo run -p freebv-srv -- --data-dir ./data
```

Design notes: [docs/design.md](docs/design.md). Security problems: please
report them privately, see [SECURITY.md](SECURITY.md).

## Licence

GPL-3.0-or-later, the same as FreeBV. See [LICENSE](LICENSE). The FreeBV
project has no terms of service; each server's operator may publish their
own rules.
