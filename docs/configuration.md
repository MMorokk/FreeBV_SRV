# Configuration reference

## The config file

`freebv-srv.toml`, next to where you start the server, or the path given
with `--config` / `FREEBV_CONFIG`. Every entry is optional. Unknown entries
are an error, so typos don't go unnoticed.

```toml
listen = "0.0.0.0:8443"      # address and port (FREEBV_LISTEN, --listen)
data_dir = "data"            # database, files, certificate (FREEBV_DATA_DIR, --data-dir)
lan_discovery = true         # announce on the local network (off when listening on localhost)
connections_per_address = 256 # at once, from one internet address; 0 for no limit

[tls]                        # see https.md
# cert = "fullchain.pem"
# key = "privkey.pem"
# names = ["shop.lan"]

# [tls.acme]                 # free Let's Encrypt certificate, see https.md
# domains = ["boards.example.com"]
# email = "you@example.com"

# [storage]                  # see storage.md; default is data_dir/blobs
# kind = "local"
# path = "/srv/freebv-blobs"
```

## Commands

| Command | Does |
| --- | --- |
| `freebv-srv` or `freebv-srv serve` | Runs the server |
| `freebv-srv setup-token` | Prints a new one-time setup token while there are no users |
| `freebv-srv fingerprint` | Prints the certificate fingerprint (none with Let's Encrypt) |
| `freebv-srv reset-two-factor <user>` | Turns off two-factor sign-in for someone locked out |
| `freebv-srv --help` | Everything else |

## Admin settings

Everything else is changed by admins in FreeBV, and stored in the database.
Defaults for a new server:

| Setting | Default |
| --- | --- |
| Name, description, rules, community links | "FreeBV server", empty |
| Join mode | Private |
| Anonymous browsing on public servers | Off |
| Guests may send boards for review (public servers) | Off |
| Allowed content | Everything (or open licences only) |
| Private files / private notes and readings | On / On |
| Private files per person | 2 GB |
| Private notes and readings per person | 50 MB |
| Largest file | 2 GB |
| Bonus space per approved submission | 0 |
| Space for files waiting for review, per person | 2 GB |
| Submissions waiting at once, per person | 20 |
| Keep rejected submissions for | 30 days |
| Requests per minute from one address (0: no limit) | 600 |
| Role for new accounts | reader |
| Sign out after unused for | 30 days |
| Join questions | none |
| Invites per person per 30 days (without unlimited invites) | 3 |
| Accounts from members' invites wait for review | yes |
| Admin work needs two-factor sign-in | yes |
| Shared AI help | Off; its own settings are in [Shared AI help](ai.md) |

## Join modes

| Mode | Without an invite | With an invite |
| --- | --- | --- |
| Private | refused | account |
| Public, invite only | refused | account |
| Public with approval | a join request with answers to your questions, reviewed by admins or moderators | account |
| Public, open | account | account |

Invites from people who can't review join requests themselves can be set to
create a join request instead of an account. Nobody can invite someone into
a role with permissions they don't have themselves.

Roles: **admin** (everything), **moderator** (review join requests and
submissions, moderate content, suspend and trust users, invite), **uploader** (publish, private files),
**reader** (browse, submit for review, private notes). Admins can change what
each role may do and add their own roles.
