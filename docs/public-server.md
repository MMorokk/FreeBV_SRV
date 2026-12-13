# Running a public server

A public server lets people outside your shop find it, join it and send in
boardviews, schematics, notes and readings. Everything here is an admin
setting in FreeBV (Servers > your server > Admin); the values below are only
the defaults.

## Opening up

1. In **Settings**, pick a public join mode: invite only, with approval, or
   open (see [join modes](configuration.md#join-modes)).
2. Decide whether people without an account may browse and download
   (**anonymous browsing**, off by default).
3. Pick the **allowed content**: everything, or open licences only. With open
   licences only, files marked proprietary or unknown are refused at upload
   and at submission.
4. Fill in the name, description, optional rules and community links
   (Discord, Matrix, a forum...). They show in the FreeBV server browser.
   Links must be `https://`; FreeBV shows the full address before opening it
   in the system browser.
5. To show up in FreeBV's server browser, add the server to a
   [server list](server-lists.md).

Hosting vendor files can carry legal risk depending on your country; the
licence filter and the tools below are there so you can decide.

## Submissions and review

Anyone signed in with the **submit** permission (every built-in role) can
send in a new device, or files, notes and readings for an existing public
device. Their files wait in a staging area nobody else can see:

- staged files count toward **space for files waiting for review** (2 GB a
  person by default), not toward their private space;
- each person may have **20 submissions waiting** at once.

The server reads every staged boardview and PDF in its sandbox right away,
so reviewers see whether each file opened cleanly.

Admins and moderators (the **review** permission) see the queue in FreeBV.
For each submission they can:

| Action | What happens |
| --- | --- |
| Approve | A new device is published as public, owned by and credited to the sender. Additions to an existing device add new files, fill empty fields and add tags; nothing is removed. Notes and readings become the device's public notes. The sender gets the **bonus space per approved submission**, and AI credits if [shared AI help](ai.md#rewards) is on. |
| Ask for changes | Sent back with your message; the sender changes it and it comes back to the queue. |
| Reject | Turned down with your reason; removed after **keep rejected submissions for** (30 days). |

People you mark as **trusted** (Admin > People, needs the *moderate users*
permission) skip the queue: their submissions are published at once.

Moderators and a device's owner can remove a public note or reading from a
device; every decision lands in the audit log.

### Submissions from guests

Turn on **guests may send boards for review** (Admin > Settings, public
servers only) to take submissions from people without an account. In
FreeBV they choose **Continue as a guest** on your server, which gives them
a session that can only submit and check on what they sent.

- All guests share one **space for files waiting for review**, and each
  guest may have at most 3 submissions waiting.
- Starting a guest session is rate-limited per address like signing in.
- A guest can't sign in again later; guests don't appear under People.
  Once nothing of theirs is waiting and the session is a week old, the
  guest is removed (published devices stay, without a credited name).

## Blocking a file

If you get a complaint about a file, a moderator can block it by its hash
(Admin > Blocked files in FreeBV). A blocked file can't be uploaded, submitted,
added to a device or downloaded, and can be taken out of every device that
lists it in the same step. Lifting the block allows it again. Both are in the
audit log.

## Abuse limits

Besides the per-person limits above, each address may make
**600 requests a minute** (Settings; 0 turns it off). If you run the server
behind a reverse proxy, every request seems to come from the proxy, so set
a limit in the proxy instead. See the [threat model](threat-model.md) for
the rest.
