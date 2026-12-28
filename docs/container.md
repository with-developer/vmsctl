# Running vmsctl as a container

Each release is also published as an image, `ghcr.io/with-developer/vmsctl`, for linux/amd64 and linux/arm64:
the static binary on a minimal base (CA certificates, no shell, no package manager; about 40 MB). vmsctl only
reads, so the host's root is mounted read-only and scanned the way `--root` scans a mounted filesystem:

```sh
docker run --rm -v /:/host:ro ghcr.io/with-developer/vmsctl:1.10.0 scan --root /host
docker run --rm -v /:/host:ro ghcr.io/with-developer/vmsctl:1.10.0 scan --root /host --fail-on high --format json > web-01.json
```

Without `--root /host` vmsctl scans its own container, and says so on standard error.

Use a version tag in anything you keep (`:0.27.0`); `:latest` follows the newest release and never a pre-release.

## What it scans

The files of the host (configuration, accounts, permissions, packages), through the mount. What exists only in a
running system (kernel parameters in `/proc/sys`, listening sockets, the effective `sshd -T` value) is not seen from a
container, so those checks report `ERROR` or `NOT_APPLICABLE` or use what the files set, exactly as for
`--root /mnt/image`. For a complete scan of a live host install the binary (`install.sh`, `.deb`, `.rpm`) and run it
there.

The image is a good fit for CI, for scanning a mounted disk or a snapshot, and for sending results to a fleet
server:

```sh
docker run --rm -v /:/host:ro -v /etc/vmsctl:/etc/vmsctl:ro ghcr.io/with-developer/vmsctl:1.10.0 \
  scan --root /host --fail-on none --push https://vmsctl.example.org:8443 --token-file /etc/vmsctl/token
```

A scan of a mounted root reports the host name the mounted system has (`/host/etc/hostname`), not the container's.

Images up to 0.26.0 were published as `ghcr.io/with-developer/hostlint`; that package was deleted on 2026-11-18. Use
`ghcr.io/with-developer/vmsctl` (0.27.0 and later).

## Verifying the image

The image is signed by the release pipeline (Sigstore keyless) and carries build provenance and an SBOM. The `cosign verify`
command needs cosign v2.6.3 or later. With v2.6.0 to v2.6.2, add `--new-bundle-format`; older versions say `no signatures found`.
(`install.sh`, which verifies the checksums of a release and not an image, needs only v2.4.2.)

```sh
cosign verify ghcr.io/with-developer/vmsctl:1.10.0 \
  --certificate-identity-regexp '^https://github\.com/with-developer/vmsctl/\.github/workflows/container\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/with-developer/vmsctl:1.10.0 --repo with-developer/vmsctl
```

The binary inside is the same one as in the release archive (`checksums.txt` is verified, then each file, before the image is
built); it prints the version of the tag it is named for. The image writes nothing, so `--read-only`
is fine.
