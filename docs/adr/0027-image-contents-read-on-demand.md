# 0027. The contents of an image's files are read when a collector asks

- Status: Accepted (amends the retained contents and their limit in [0011](0011-scan-container-images.md))
- Date: 2026-12-24

## Context

The image loader kept the contents of every file up to 1 MiB in memory, and refused an image with more than 512 MiB of
them. That refused `node:22` (#587), one of the most used images, and made `golang:1.27` and `rust:1-bookworm` take 550 to 580 MB.
A scan of these images reads about 45 files, less than 1 MB; a hardened host image with many units, about 230 files.
Almost everything that was kept was never read.

What must not happen is a check that passes because the loader left out a file: rules, collectors and the images change,
and the reader of a file may take "cannot read it" for "it says nothing".

## Options

1. **Keep by path**: only what the collectors are known to read. Small, but the list then decides results. A new
   collector, a file behind a symbolic link or a hard link, or another distribution's layout would read as an error until somebody
   noticed.
2. **Keep by size**, with a lower size than 1 MiB. The collectors look into programs (`useradd` is over 200 KB) and package
   databases (megabytes), and the files up to 256 KiB of `node:22` alone are 377 MB.
3. **Load twice**: scan with metadata only, note what was missing, load again with those files. What a collector reads
   depends on what it read before, so it takes an unknown number of rounds.
4. **Remember where the contents are** and read them when they are asked for. Nothing has to be guessed. In a
   compressed layer, though, a place is only reached by unpacking everything before it.

## Decision

Option 4, with the list of option 1 only as a cache.

- For every regular file the loader records the layer, the offset in the unpacked layer and the SHA-256 of the contents,
  taken in the pass that checks the digests of the layer. The merged filesystem (whiteouts, replaced files, hard links,
  links in parents) carries that record as it carried the contents.
- `hostfs.ImageFS` reads the contents from there. The denylist comes first, as before. What is read must have the recorded
  SHA-256, so what a check sees is what the digests vouched for, although the archive is read again.
- In a layer that is not compressed (what `docker save` writes with the classic image store), that is one read at an offset. In a
  gzip layer it is a pass over the layer up to the file; files asked for in the order of the layer share a pass.
- To spare those passes, the loader keeps the files of a gzip layer that scans usually read (`hostfs.ImageReadOften`:
  `/etc`, the units, the PAM modules, the package databases...), and `ImageFS` keeps small files that were read once, together up
  to 64 MiB. **The list decides only how fast a file is read.** A file that is not in it, or for which there is no
  room, is read from the layer.
- **A read that fails refuses the scan.** When the archive changed, cannot be read any more or a limit is hit, the
  read is an error that never looks like an absent file, `ImageFS.Err` remembers it, and `engine.Scan` returns it instead of
  a result: some collectors take an unreadable file for one that says nothing.
- A file can be read up to what the reader accepts (16 MiB; more for a package database), as on a host, and not up to 1 MiB.
- Sparse files (PAX `GNU.sparse.*`) have contents that are not in the layer as such. They stay as they were: kept in memory up
  to 1 MiB (a package database: whatever its size), larger ones read as "too large", and more of them than fit refuses the image.

Limits for hostile images: those of ADR 0011 on files, entries, names and 16 GiB unpacked stay. The 512 MiB of contents
in memory become 64 MiB, and passing them no longer refuses the image. New: at most 64 GiB are unpacked again over a
scan; past that the scan is refused. The collector timeouts bound the time as they do on a host. An image made for it (64 MiB of
filler, then 14 GiB of zeros before `/etc/passwd`, in one gzip layer of 65 MB) is refused after 22 s with 116 MB of memory.
The tree of a million files is what can take the most: about 570 MB for 900,000 files, and up to 512 MiB more before.

## Consequences

- Peak memory and time of a scan (macOS, arm64; `docker save`, and the same image with gzip layers), with the same results
  before and after:

  | Image | Before | After |
  |---|---|---|
  | `node:22` | refused | 73 MB, 1.1 s |
  | `golang:1.27` | 550 MB, 1.0 s | 74 MB, 0.9 s |
  | `rust:1-bookworm` | 565 MB, 1.5 s | 69 MB, 1.4 s |
  | `postgres:17` | 282 MB, 0.6 s | 63 MB, 0.5 s |
  | `debian:12` | 178 MB, 0.2 s | 57 MB, 0.2 s |
  | `node:22`, gzip | refused | 81 MB, 5.5 s |
  | `golang:1.27`, gzip | 578 MB, 4.1 s | 82 MB, 4.5 s |
  | `debian:12`, gzip | 179 MB, 0.7 s | 60 MB, 0.7 s |

- The archive has to stay in place until the scan ends, not only until it is loaded.
- A new collector that reads files elsewhere works on images as it is; adding its place to `ImageReadOften` only makes it
  faster on gzip layers.
- To undo this, keep the contents in `addContents` again: nothing outside `internal/image` and `ImageFS` depends on it but
  `Host.Err`.
