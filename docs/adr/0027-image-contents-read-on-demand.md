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
3. **Remember where the contents are and read them there** when a collector asks. Nothing has to be guessed. In a compressed
   layer, though, a place is only reached by unpacking everything before it. Tried first: with one layer of 6 GiB and a few files
   behind it, five collectors ran out of their 30 seconds and results that were decided before became `ERROR`.
4. **Remember where the contents are, and scan again**: a read of contents that are not in memory fails and is noted; after the
   scan, everything noted is read in one pass over each layer, and the scan is done again. What a collector reads depends on what it read
   before, so it may take several rounds.

## Decision

Option 4, with the list of option 1 only as a cache. A scan of the files in memory takes some 30 ms, so a round is cheap.

- For every regular file the loader records the layer, the offset in the unpacked layer, the size and the SHA-256 of the contents,
  taken in the pass that checks the digests of the layer. The merged filesystem (whiteouts, replaced files, hard links,
  links in parents) carries that record as it carried the contents.
- The loader keeps the files that scans usually read (`hostfs.ImageReadOften`: `/etc`, the units, the PAM modules, the package
  databases...), up to 64 MiB. **The list decides only how many rounds there are.** Usual images take one; with an empty list,
  ten stock and hardened images took three to six rounds and gave the same result document.
- `ImageFS` refuses what it refused before (the denylist, files too large for the reader). Contents that are not in memory read as an
  error that is not that of an absent file, and are noted. The small files next to a noted one are read along with it, because some
  collectors stop at the first file of a directory that they cannot read and would ask for one per round.
- After a round, `engine.Scan` calls `Host.ReadWanted`. When anything was noted, it is read from the layers, outside the collectors'
  timeouts, and must have the recorded SHA-256: what a check sees is what the digests vouched for, although the archive is
  read again. **The round is thrown away whole**, because some collectors take an unreadable file for one that says nothing. Only a
  round in which every file that was asked for was there gives a result.
- When the archive changed or cannot be read any more, or a limit is hit, there is no result: the scan is refused.
- A file can be read up to what the reader accepts (16 MiB; more for a package database), as on a host, and not up to 1 MiB.
- Sparse files (PAX `GNU.sparse.*`) have contents that are not in the layer as such. They stay as they were: kept in memory up
  to 1 MiB (a package database: whatever its size), larger ones read as "too large", and more of them than fit refuses the image.

Limits for hostile images: those of ADR 0011 stay (files, entries, names, 16 GiB unpacked, 512 MiB of contents in memory), but
the last one now counts only what the scan reads, not everything the image has. New: at most 64 GiB are unpacked again over a scan, and
at most 100 rounds or 10 minutes; past that the scan is refused.

Images made for it, each one gzip layer:

| Image | Before | After |
|---|---|---|
| 64 MiB of filler that takes the room, 14 GiB of zeros, then `/etc/passwd` and the like | 113 MB, 8 s | 118 MB, 16 s, same result |
| 15 GiB of zeros, then 40 scripts that each source the next | 49 MB, 9 s | refused after 21 s, 54 MB |
| 12,000 files of 1 MiB | refused | 57 MB, 11 s |
| 900,000 files | 515 MB, 3 s | 493 MB, 4 s |
| 6 GiB of zeros, then units and scripts in unusual places | 48 MB, 4 s | 53 MB, 6 s, same result |

## Consequences

- Peak memory and time of a scan with `kisa-2026` and `essentials` (macOS, arm64; the archive of `docker save` with plain layers, and
  the same image as an OCI archive with gzip layers). The result documents before and after are the same but for durations:

  | Image | Before | After |
  |---|---|---|
  | `node:22` | refused | 82 MB, 1.1 s |
  | `golang:1.27` | 556 MB, 0.9 s | 82 MB, 0.9 s |
  | `rust:1-bookworm` | 562 MB, 1.3 s | 77 MB, 1.3 s |
  | `postgres:17` | 280 MB, 0.5 s | 74 MB, 0.5 s |
  | `debian:12` | 181 MB, 0.2 s | 59 MB, 0.2 s |
  | `node:22`, gzip | refused | 82 MB, 5.3 s |
  | `golang:1.27`, gzip | 540 MB, 4.0 s | 84 MB, 4.4 s |
  | `debian:12`, gzip | 181 MB, 0.7 s | 61 MB, 0.7 s |

- The archive has to stay in place until the scan ends, not only until it is loaded.
- A new collector that reads files elsewhere works on images as it is; adding its place to `ImageReadOften` only saves it a round.
- `engine.Scan` may run the collectors more than once for an image, never for a host.
- To undo this, keep the contents in `addContents` again: nothing outside `internal/image`, `ImageFS` and the loop in `engine.Scan`
  depends on it.
