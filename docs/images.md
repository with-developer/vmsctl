# Scanning container images

`vmsctl scan --image-tar FILE` checks the filesystem of a container image from the archive that
`docker save` (or `skopeo copy ... oci-archive:FILE`) wrote, with the same checks and the same result
document as a scan of a host or of a mounted root (`--root`). Nothing is mounted, run or written, and no
container engine, daemon or registry is involved:

```sh
docker save app:1.4 -o app.tar
vmsctl scan --image-tar app.tar --fail-on high --format sarif --output vmsctl.sarif
```

`--image-tar` also takes a directory holding an OCI layout, which `skopeo copy docker://app:1.4 oci:app` or
`crane pull --format oci app:1.4 app` writes: a CI job without a Docker daemon can pull the image that way and scan it.

The report names the image: `host.hostname` is its reference (the first tag of the archive, else the file
name) and `scan.target.root` is `image:<reference>`, and `scan.target.kind` is `root`, as for `--root`.

## What an image scan covers

The filesystem the layers make, as a container starts from it. Like any scan of a root that is not
running, it cannot know the live state: sockets, running services and commands report `NOT_APPLICABLE`
or `ERROR` as with `--root`. It does not see what the runtime adds or decides: `/etc/hosts`,
`/etc/resolv.conf`, mounted volumes, the user the container runs as, capabilities, seccomp and a
read-only root filesystem are not in the layers. Nor does it run the image's command: a file that a `chmod` or `chown` in `ENTRYPOINT` or
`CMD` itself opens up is `ERROR` in the check of its permissions, but what a start script does is not looked at. A pass means "the image filesystem is configured like
this", not "the container is hardened".

An image and a container made from it agree: the end-to-end tests scan the stock image of every supported
distribution from its archive and compare every control and check with the scan inside a running
container.

Many controls are about a host that runs services and has people logging in: a time synchronization service,
account lockout, password aging. A container image does not run them (its host does), so such controls usually
`FAIL` for an image although they are not a defect of it. Choose what you gate on: `--fail-on high`, a
[waiver](configuration.md#waivers) with a reason for the controls that are the host's job (a waiver for an image
names the image reference as the host name: `hosts: ["app:*"]`), or a [policy pack](packs.md) with the controls
that matter for your images. The kernel parameters, the firewall and the automatic updates of the `essentials` profile do not apply to an image.

Some images cannot be judged and are refused or report `ERROR`:

- An image without an operating system (`scratch`, most distroless images: no `os-release`) is refused,
  because an absent file would read as a pass.
- Images without a package database (distroless, `ubi-micro`) report `ERROR` for the checks that read the
  installed packages.

### Alpine

vmsctl reads the package database of Alpine (`apk`), so a check of a [policy pack](packs.md) that reads the
installed packages (`packages.installed`) decides on an Alpine image as it does on the others. No check of
`kisa-2026` or `essentials` that applies to an image is decided by them. Alpine is not one of the supported
distributions, and its results need more care:

- Package names are those of Alpine: `bind`, not `bind9`. A name that Alpine does not use is never installed there, so
  a check that only looks for `telnetd` passes on every Alpine image. The telnet, FTP, TFTP and HTTP servers of
  BusyBox are in `busybox-extras`: check for that name too, as in
  `!("telnetd" in packages.installed) && !("busybox-extras" in packages.installed)`. What `busybox` itself has
  (`crond`, `ntpd`, `syslogd`) is not listed as packages.
- The services of OpenRC are those of the runlevels that a boot goes through (`/etc/runlevels`, with the runlevels that
  `/etc/inittab` names), and those that these need or want. The programs that `/etc/inittab` starts itself count too.
- A few checks report `ERROR` because they depend on the distribution, and it is not one they know.

## Archives it reads

- `docker save` archives, and OCI layouts (`index.json`, `blobs/sha256/...`) in an archive or a directory, with
  layers uncompressed or gzip. The archive itself must be a plain tar: unpack a `.tar.gz` first. In a directory, only
  its regular files are read, through the directory: a name or a symbolic link that leads out of it is refused (a
  hard link is a file of the directory; what is read is still checked against the digests).
- One image, for one platform, per archive. An archive that holds several images or a multi-platform
  index is refused: save one (`docker save --platform linux/amd64`, or `skopeo copy --override-arch`).
- Only `linux` images. zstd, xz and bzip2 layers are refused with a message, not skipped; layers that
  are not in the archive (URLs) too.
- The digests are checked: every layer against the digest in the manifest (OCI) and the one in the image
  configuration, so a damaged or altered archive is refused.

## It is untrusted input

The archive can be hostile, so the loader is strict. Anything ambiguous, over a limit or different from
what a container runtime would see refuses the scan with an error: a partial filesystem would make
checks for absent files pass.

- Entry names are cleaned like a runtime does; a name that climbs out of the image is refused.
  Symbolic links resolve inside the image, never outside it. Hard links take mode and owner from the file
  they link to, and a hard link to a file on the sensitive-path denylist is still denied.
- Layers are applied in order: whiteouts (`.wh.NAME`) and opaque directories (`.wh..wh..opq`) remove what
  the layers before had, wherever they are in the layer; what the same layer added stays.
- Limits: 1,000,000 files, 3,000,000 archive entries, 16 GiB unpacked, paths of 4096 bytes and names of
  255 bytes, and 512 MiB of file contents that the checks read.
- Only the contents that the checks read are kept in memory, so a scan takes about as much memory for a large image as for a
  small one (60 to 100 MB for the usual ones). A file in an unusual place is read from the archive when a check asks for it (up to 64 GiB
  are unpacked again for that), so leave the archive in place until the scan ends. What is read again is checked against what the digests
  vouched for; if the archive changed or cannot be read any more, the scan ends with an error and gives no result.
- A file is read up to 16 MiB, as on a host, and the package databases (`/var/lib/dpkg/status`, the rpm database,
  `/lib/apk/db/installed`) further. A larger file fails as "too large", never as "absent", so a check that needs it reports
  `ERROR` or `MANUAL` instead of passing. The same goes for any other file over 1 MiB that the
  layer holds as a sparse file.

## Sending the result to a fleet server

An image is an asset of its own on a [fleet server](fleet.md), next to the hosts: the dashboard has an **Images** list, and an
image is never "stale" (nothing reports for it on a schedule) and is not counted among the fleet's hosts in its numbers.

```sh
docker save ghcr.io/acme/app:1.4 -o app.tar
VMSCTL_TOKEN=hlt_ing_... vmsctl scan --image-tar app.tar --push https://vmsctl.example.org:8443 --fail-on high
```

The image is named by its repository (`ghcr.io/acme/app`: the reference of the archive without its tag), so the tags of one
image are one history: every scan records the tag and the image ID (the digest of its configuration). An archive that names
no image (saved without a tag) needs `--name ghcr.io/acme/app`, and `--name` overrides the name of a tagged one. The token
of CI is bound to a prefix, so one token serves an organization and no further:

```sh
vmsctl server token create --name ci --host 'ghcr.io/acme/*'
```

A name is a host or an image, never both, and an image has no host ID. Results can be signed like any other (`--sign-key`).

## Not yet

Streaming from a registry, zstd layers, and file capabilities
(`security.capability`), which the set-ID checks cannot see in an image.
