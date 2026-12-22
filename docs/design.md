# Design notes

## Files are blobs named by their hash

Every file is identified by the BLAKE3-256 hash of its original, uncompressed
bytes, written as 64 lowercase hex characters. The FreeBV app uses the same id
for boards and files, so a file is the same thing on every server and in the
app's local cache.

The server stores each blob once, under `blobs/ab/cd/<hash>` (with `.zst`
when it is kept compressed). A blob is compressed with zstd when that saves
at least 13%; boardview text formats shrink 4 to 17 times, PDFs and zip-based
formats barely move and are kept as they are.

Downloads send the stored bytes untouched, together with the hash and the
encoding. The client unpacks while it receives, with a hard size limit, checks
the hash and only then writes the file into its cache.

## Knowing a hash is not access

Deduplication must not let someone who only knows a file's hash read it. So:

- Downloading a blob needs read access to something that uses it (a device
  the user can see, or a file they uploaded themselves).
- Uploading can skip the bytes only when the user can already read that blob.
  Otherwise the bytes must be sent, even though the server keeps a single copy.

## Devices

A device is one product (a laptop model, a console) with its boardviews and
PDFs. It is the same record the FreeBV app keeps locally
(`freebv_proto::Device`), so it moves between the app and a server unchanged;
its id is a ULID the app chose, so the same device keeps one id everywhere.

Each device has an owner and a visibility:

| Visibility | Listed and searchable by | Opened by | Files downloadable by |
| --- | --- | --- | --- |
| Private | the owner | the owner | the owner |
| Unlisted | the owner | anyone who can read the server and has the id | the same, naming the device (`?device=<id>`) |
| Public | everyone who can read the server | the same | the same |

"Can read the server" means a role with `content.read`, or nobody signed in
on a public server that allows anonymous reading.

- Adding a public or unlisted device needs `content.upload`; a private one
  needs `private.files`, and the server must keep private files.
- Every file must already be on the server and readable by the person adding
  it. The server fills in the real file sizes, the author and the times.
- On a server that takes open licences only, every file of a public or
  unlisted device must carry an open licence.
- The owner can change or delete a device. Moderators can change or delete
  public and unlisted ones, never private ones. Every change is in the audit
  log.
- `GET /devices?q=` matches words in the name, brand, model, board number,
  tags and file names. `GET /search?q=` also looks inside the files (below).

## Search inside files

When a device is added or changed, its boardviews and PDFs are queued to be
read. A background job reads each file once (files are shared by hash, so a
file used by ten devices is read once) and keeps what it found: part names,
part values and packages, net names, and the text of PDFs (up to 2 MB of
text per file). Then the device goes into a full-text index (Tantivy, in
`<data_dir>/index`). The index can always be rebuilt from the database: delete
the folder and restart, and every device is queued again.

Search needs every word to match somewhere in the device: its name, board
number and tags count most, then parts and nets, then PDF text. The index
holds only public devices and each person's own, and every hit is checked
against the database again before it is returned, so a stale index never
shows a private device. `pending` in the reply says how many files are still
waiting to be read, so a new upload can be told apart from "no match".

### Community notes

`GET /search/notes` finds single notes, for people and for FreeBV's AI help.
It covers only notes published with a device through a submission, and only
while that device is public. Notes people sync for themselves are never
indexed, and neither are notes of private, shared or unlisted devices, so
they can't be found even by their owner this way. A note matches with any
word of the search; words in the note count more than the device's name.
Notes on the board file the app has open come first.

### Files are read in a sandbox

Boardview and PDF parsers handle files written by strangers, so they never
run inside the server. The server starts a copy of its own program
(`freebv-srv extract`), hands it the file on stdin and reads a short JSON
summary from stdout. The child:

- is killed after 60 seconds, gets at most 256 MB of input and may print at
  most 16 MB;
- starts with an empty environment, so no secrets in variables;
- on Linux, macOS and other Unix: may use at most 60 s of CPU, may not write data
  to files, open more than a few files, start processes or dump core; on Linux
  and the BSDs also at most 1 GiB of memory;
- on Linux 5.13 and newer: is locked by Landlock so it can open no file and,
  from Linux 6.7, make no network connection.

Windows has the time and size limits only. A file that fails to parse, or
kills its reader, is marked failed and the device is still found by its name.
`freebv-srv extract selftest` prints which limits hold on this machine.

## Notes and readings sync

The FreeBV app keeps notes, reading sets and readings per boardview. Each
record has an id, an update time and, once deleted, a tombstone, so two
copies edited apart can always be merged: for each record the copy with the
later update time wins, and a delete wins over the copy it deleted.

The server keeps each user's records and merges with the same rule:

- `POST /sync` sends records changed on a computer. The server stores each
  one only if it is newer than its own copy, so sending an old copy or the
  same copy twice changes nothing.
- `GET /sync?since=<cursor>` returns records stored after that point, in
  the order they were stored. A computer that was offline for a day asks
  with its last cursor and gets only the changes, a few KB.

Records belong to the user who sent them. Another user sending the same
record id gets their own copy; it never changes yours. A note's photos must
be files the user can already read (upload them as private files first).

Each user has a limit for notes and readings (`private_notes_quota`, 50 MB
by default, per-user overrides in the admin panel); deletes are always
taken, so a full account can still free space. One record may be at most
64 KB of JSON. The admin switch `private_notes_enabled` turns sync off for
everyone. Sharing notes and readings with other people comes with groups.

## Groups and sharing

A group is a list of people on one server, such as the technicians of a
shop. Anyone who can read the server can make groups (up to 50 each, 500
members per group). The person who makes a group owns it and is a manager;
managers add and remove members, make others managers, and rename it. Only
the owner deletes it. Anyone can leave a group. People outside a group can't
see that it exists.

A device's owner can share it with a group they are in, either to view or to
edit:

- Members can then list, search, open and download it, even when it is
  private.
- With editing, they can also change its name, details and files. They
  can't change who sees it, change its sharing or delete it. Editing a
  private device also needs their own `private.files` permission, because
  files they add count as theirs.
- Leaving the group, the share being removed, or the group being deleted
  takes the access away at once. Search follows within seconds, and every
  search hit is checked against the database first anyway.

Every group and sharing change is in the audit log.
