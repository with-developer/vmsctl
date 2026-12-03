# 0020. Scanning an OCI layout directory

- Status: Accepted (takes up one of the later decisions of [0011](0011-scan-container-images.md))
- Date: 2026-12-03

## Context

ADR 0011 reads a container image from an archive (`docker save`, an OCI archive) and left directory-form OCI layouts
for later. Tools that pull without a Docker daemon (`skopeo copy docker://app:1 oci:app`, `crane pull --format oci`)
write such a directory, and a CI job that has one should not have to tar it first (#164).

A directory brings what an archive does not: symbolic links that the filesystem follows, files that are not regular
(a FIFO, which blocks whoever opens it), and files that change while they are read.

## Decision

`scan --image-tar` also takes a directory. The loader reads the image's files through one interface, from an
archive or from a directory; the plan, the digests, the limits and the refusals of ADR 0011 are the same for both.

For a directory:

- It is opened as an `os.Root`. Every name and every symbolic link is resolved inside it; one that leads out is
  refused. A hard link is a file of the directory like any other; what is read is still checked against the
  digests.
- Only regular files are read. The type is checked before a file is opened (opening a FIFO would wait forever),
  and the file that was opened must be the one that was checked.
- An entry that exists but cannot be read (no permission, a link out, not a file) is an error, never an absent
  file: a `manifest.json` that cannot be read refuses the scan rather than letting `index.json` be read in its
  place.
- A layout with no reference is named after its directory (its absolute name, so `.` names the directory it is).

## Consequences

- One flag for archives and directories; the GitHub Action's `image-tar` input takes either.
- Streaming from a registry and zstd layers remain later decisions of ADR 0011.
