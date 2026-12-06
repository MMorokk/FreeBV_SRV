# FreeBV server list

A list of public [FreeBV](https://github.com/MMorokk/FreeBV) servers, shown
in FreeBV's **Browse servers** window. The list only points at servers: it
hosts no files, and each server has its own rules.

## Add your server

1. Make the server public (any public join mode) and give it a name and a
   description in FreeBV: Servers > your server > Admin > Settings.
2. Copy `servers/example.toml.sample` to `servers/<your-server>.toml`, fill
   in the address (and the fingerprint if the certificate is self-signed).
3. Open a pull request. A check asks your server for its info; once it
   passes and a maintainer merges it, the server shows up in FreeBV within a
   day.

Servers that stop answering for a week drop out on their own. To take a
server off, open a pull request that deletes its file, or an issue if it
breaks the rules below.

## What is listed

- Only public FreeBV servers that answer over HTTPS.
- Names, descriptions and links come from the server itself and are
  refreshed daily.
- Maintainers may remove a server that misleads people or harms them.

## How it works

A daily GitHub Action runs `freebv-list build`, which asks each server for
`/api/v1/info`, writes `servers.json` and signs it into
`servers.json.minisig` with the key in the repository secret
`FREEBV_LIST_KEY`. FreeBV checks the signature against `minisign.pub` (or a
key built into the app for the official list), so a mirror or a changed file
is refused.

## Run your own list

Use this repository as a template, then:

```sh
cargo install --locked --git https://github.com/MMorokk/FreeBV_SRV freebv-list
freebv-list keygen .        # writes minisign.pub and minisign.key
```

Commit `minisign.pub`, put the contents of `minisign.key` in the secret
`FREEBV_LIST_KEY`, delete the key file, and edit `list.toml`. Anyone can
import your list in FreeBV by pasting the repository's link.
