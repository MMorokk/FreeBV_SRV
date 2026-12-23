# Plugins

A FreeBV server can hold two kinds of plugin, both as signed `.fbvp`
packages made with `freebv plugin pack` (see FreeBV's
[docs/PLUGINS.md](https://github.com/MMorokk/FreeBV/blob/main/docs/PLUGINS.md)):

- **Server plugins** (`kind = "server"`) run inside the server and check
  things as they happen.
- **App plugins** (`viewer`, `format`) are offered to members. You can mark
  one as **required**: members are asked to install it when they join.

Manage them in FreeBV under **Servers > Admin > Plugins**. Every change needs
the `admin.plugins` permission and a recent two-factor check, and goes in
the audit log.

## Server plugins

They run in a sandbox with no network, no files and no access to the
database. Each call sees one item and has 64 MiB of memory and 2 seconds.

| Hook | Permission | What it sees | What it can do |
| --- | --- | --- | --- |
| `upload.validate` | `upload.read` | size, visibility, the uploader's role, the first 1 MiB | refuse the file with a reason |
| `submission.review` | `submission.read` | name, sender, how many files and records | refuse it, or leave a note for moderators |
| `search.index` | `search.read` | the part, value and net names already found in a file | add search words |
| `ai.reward` | `ai.reward` | an approved submission: name, sender, counts of files, notes and reading sets, length of the notes, credits so far | give other credits, within the monthly cap |
| `ai.request.filter` | `ai.read` | the member, their role, the model, the text of the conversation | refuse the question with a reason |

A plugin may also keep up to 8 MiB of its own data (`server.kv`).

- On first install a server plugin gets the permissions it asks for. You
  can take any of them away; each hook stops when its permission goes.
- An update keeps your grants. Anything new it asks for waits until you
  grant it.
- A submission with a plugin note always waits for a moderator, even from a
  trusted member.
- If an upload check fails (crash, too slow), the upload is refused: a
  check that did not finish never lets a file through. The same goes
  for an enabled plugin that can't start. After three failures in a row the
  plugin list shows an error, but the check stays on until you turn it off. Each plugin's log is under **Log**.

- AI questions are treated the same way: if a check fails or can't start,
  the question is refused. If a reward plugin fails, the submission earns
  what your reward table says. See [ai.md](ai.md).

## App plugins

The server only stores and lists them. People see them in the server's
details, and FreeBV downloads the package from
`/api/v1/plugins/<id>/package`, checks it against the hash and key in the
server info, and shows its normal install screen. A server can never install
a plugin or grant it permissions by itself. Installed plugins only work on
the server that asked for them.

A required plugin must name its public source in `plugin.toml`.

## Updates and keys

- Uploading a newer version replaces the old one. Older versions, and the
  same version with different contents, are refused.
- A package signed with a different key than the installed one is refused
  unless you confirm the new key. Only do that if the publisher told you
  their key changed.

## API

| Route | What |
| --- | --- |
| `GET /admin/plugins` | list, with grants, hooks, errors and fault counts |
| `POST /admin/plugins?required=&new_key=` | install or update (body: the `.fbvp`) |
| `PATCH /admin/plugins/{id}` | `enabled`, `required`, `granted` |
| `DELETE /admin/plugins/{id}` | remove it and its stored data |
| `GET /admin/plugins/{id}/log` | its log since the server started |
| `GET /plugins/{id}/package` | an enabled app plugin's package (no sign-in) |
