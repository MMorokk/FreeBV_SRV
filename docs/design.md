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
- Search for now matches words in the name, brand, model, board number, tags
  and file names. Search of parts, nets and PDF text comes with the search
  index.
