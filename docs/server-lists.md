# Server lists

FreeBV's **Browse servers** window shows servers from signed lists. The
official list lives in its own repository; anyone can run another list, and
people add it in FreeBV by pasting its link (GitHub, Codeberg, GitLab, any
Forgejo or Gitea host, or a direct link to a `servers.json`).

## Getting your server listed

1. Choose a public join mode in Admin > Settings and fill in the name,
   description and community links. Only public servers are listed.
2. Add a file for your server to the list's repository by pull request; the
   list's README says how. A self-signed server needs its fingerprint
   (`freebv-srv fingerprint`) in the entry.
3. The list rebuilds daily from what your server reports at `/api/v1/info`,
   so later changes to your name or links show up on their own.

## Running a list

A list repository holds `list.toml`, one `servers/<name>.toml` per server,
and three files written by the `freebv-list` tool from this repository:

| File | What |
| --- | --- |
| `servers.json` | The list: each server's address, fingerprint, name, description, join mode, licence filter, links, counts, tags and when it last answered |
| `servers.json.minisig` | A [minisign](https://jedisct1.github.io/minisign/) signature of it |
| `minisign.pub` | The list's public key |

Start from [`contrib/server-list`](../contrib/server-list): it has the README,
`list.toml`, a sample entry and two GitHub Actions (check entries on pull
requests, rebuild and sign daily).

```sh
cargo install --locked --git https://github.com/MMorokk/FreeBV_SRV freebv-list
freebv-list keygen .   # once: minisign.pub (commit) and minisign.key (secret)
freebv-list check .    # ask every server, change nothing
freebv-list build .    # write and sign servers.json
freebv-list verify .   # check the signature
```

Keep the secret key only in the repository secret `FREEBV_LIST_KEY`.
Servers that stop answering stay listed for `drop_after_days` (7) with their
last known details, then drop out.

## How FreeBV trusts a list

- The official list's key is built into FreeBV.
- For any other list FreeBV shows the key when you add it and remembers it;
  if the list is later signed with another key, FreeBV refuses it and tells
  you.
- A list is only a directory. Adding a server from it still goes through
  the normal steps: FreeBV shows the server's certificate fingerprint and
  info before you sign in.
