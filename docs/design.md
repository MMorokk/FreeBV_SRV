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
