# Threat model

FreeBV_SRV is meant to be run by anyone, including as a public server that
strangers join and upload to. This page lists what we defend against, how,
and what is still open, so operators and reviewers can check it. It follows
STRIDE and is updated with every feature that changes who can do what.

## What we protect

- Private files, private notes and readings, unlisted devices: readable only
  by their owner (and groups they share with).
- Staged files in submissions: only the sender and reviewers.
- Accounts: passwords, sessions, two-factor secrets, admin rights.
- The server itself: its disk, memory, CPU and the machine it runs on.
- Every FreeBV app that opens a file from a server.

## Who might attack

| Who | Can | Wants |
| --- | --- | --- |
| Anyone on the internet | reach `/info`, sign up or ask to join on public servers, read if anonymous reading is on | other people's files, a crash, a foothold on the host |
| A signed-in member | everything their role allows, upload or stage files, submit | more than their role allows, other members' private data |
| A malicious file | runs through the parsers on the server and in every app that opens it | code execution, a hang, memory exhaustion |
| A rogue or careless moderator | review and moderate | publish what should not be public; erase things quietly |
| Someone on the network path | see and change traffic | read or change files and sessions |

The operator and anyone with the host's disk are trusted: there is no
encryption at rest (decided: TLS only).

## STRIDE

| Threat | Where | Defence | Tested by |
| --- | --- | --- | --- |
| **Spoofing** a user | login, sessions | Argon2id in a small fixed pool, per-IP and per-name login limits, random 256-bit session tokens stored as BLAKE3 hashes, idle expiry, TOTP | `tests/two_factor.rs`, `tests/api.rs` |
| Spoofing the server | the app connecting | TLS 1.3 only; self-signed servers pinned by fingerprint on first use, a changed certificate refused | client `e2e.rs` |
| **Tampering** with files | storage, transfer | files are named by their BLAKE3 hash; server and client check it after every transfer | `tests/storage.rs`, client `e2e.rs` |
| Tampering with notes by sync | `/sync` | records kept per owner; last-writer-wins merge never crosses owners; times range-checked | `tests/sync.rs` |
| Skipping review | submissions | staged files are invisible to others; only `moderation.review` decides; only pending ones can be approved; the licence filter and file blocks are checked again at approval | `tests/submissions.rs`, permission matrix |
| **Repudiation** | admin and moderation actions | every change to users, roles, settings, devices, submissions and blocks is in the audit log with who and when | audit assertions in tests |
| **Information disclosure** by hash | blob downloads | knowing a hash is not access: reads need a device you can see, your own upload or a submission you may review; "missing" and "not yours" give the same answer | `tests/devices.rs`, `tests/submissions.rs` |
| Disclosure by search | `/search` | the index stores who may see each device; results are checked again against the database | `tests/groups.rs` |
| Private notes in community search | `/search/notes` | only notes published with a device are searched, and only while it is public: synced notes and notes of private, shared or unlisted devices never enter the index; every hit is checked again against the database | `tests/submissions.rs` |
| Disclosure by ids | all routes | random ULIDs, never counters; unknown and forbidden look alike | permission matrix |
| **Denial of service** by requests | every route | per-address request limit (`requests_per_minute`), body size limits, 30 s timeout on API calls, bounded pages, `connections_per_address`, stalled uploads end after a minute | `tests/moderation.rs`, `tests/hardening.rs` |
| DoS by storage | uploads, staging, notes | per-user quotas for private files, staged files and notes; largest file setting; open submissions per person | `tests/storage.rs`, `tests/submissions.rs`, `tests/sync.rs` |
| DoS or worse by a crafted file | parsers, pdfium | parsing runs in a separate `freebv-srv extract` process with memory, CPU-time and file-size limits, no network and (Linux) Landlock; crashes only fail that file | `tests/extract.rs` |
| Zip bombs | zstd downloads | the client unpacks with a hard size limit and a 128 MiB window | client tests |
| Misuse of the server's AI key | `/ai/turn`, `/ai/turn/stream` | the server adds FreeBV's own prompt and tool list and allows only admin-chosen models; conversations may hold only text, FreeBV tool calls and their text results, and as many JPEG or PNG photos (sent as data, never links) as the admin allows; the request is read only after the member's right to ask is checked; per-member allowance, daily limit, rate and concurrency limits, a whole-server monthly budget, account age and moderator blocks; the key is never returned, logged or sent anywhere but Anthropic | `tests/ai.rs` |
| Farming AI rewards | submissions | rewards only on approval, capped per month, also when a plugin sets the amount, taken back when the device is taken down; every change in an append-only ledger | `tests/ai.rs` |
| **Elevation of privilege** | roles | permissions are checked on the server for every request; nobody can invite into a role with permissions they lack, and an invite stops working when its maker loses them; admin rights can only be given out, or acted on, by someone who holds them; admin work, and inviting an admin, needs a TOTP check in the last 12 hours | permission matrix, `tests/join.rs`, `tests/hardening.rs` |
| Elevation via server plugins | hooks | only admins (`admin.plugins` plus a recent TOTP check) install signed `.fbvp` packages; the signing key is pinned, older versions and same-version swaps are refused; plugins run as WASM with no WASI, no network and no files, see one item per call and only through permissions the admin granted; 64 MiB / 2 s per call; a failing upload or AI check refuses the file or question, however often it fails | `tests/plugins.rs`, `tests/ai.rs`, FreeBV `freebv-plugin-host` tests |
| Plugins reading AI questions | `ai.request.filter` | needs `ai.read`, which the admin can take away; members see the names of plugins that read their questions (`/ai`) and every plugin's permissions (`/info`); plugins get text only, never photos or the AI key, and can't change a request | `tests/ai.rs` |
| Servers pushing app plugins | `/info`, `/plugins/{id}/package` | a server only lists plugins and serves packages; the app checks the hash and signature and always shows its own consent screen; required plugins must have public source; a server can never grant permissions | `tests/plugins.rs` |

## Known gaps

- The request limit keys on the socket address. Behind a reverse proxy every
  request comes from the proxy; limit there too until forwarded addresses are
  supported.
- AI limits that need no database (turns per minute, turns at once) are kept
  in memory and reset when the server restarts. The monthly budget is checked
  before each turn, so turns already running can go slightly over it; set a
  spending limit in the Anthropic Console as well.
- Sandboxing is weakest on Windows hosts (process limits only) and macOS.
- No outside security review yet. It is planned before public mode is called
  stable; reports are welcome through [SECURITY.md](../SECURITY.md).
