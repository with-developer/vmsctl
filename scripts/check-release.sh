#!/bin/sh
# Checks the artifacts GoReleaser built into dist/ (a snapshot in CI, or a
# release before it is announced) and that install.sh installs them and
# refuses a tampered archive. Runs on linux/amd64 or linux/arm64.
#
#   scripts/check-release.sh [dist]
set -eu

dist=$(cd "${1:-dist}" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
version=v$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' "$dist/metadata.json")
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*)
	echo "no build for $(uname -m)" >&2
	exit 1
	;;
esac
fail() {
	echo "check-release: $*" >&2
	exit 1
}

echo "checking $version in $dist"
(cd "$dist" && sha256sum -c --quiet checksums.txt) || fail "checksums.txt does not match the files"
for f in "$dist"/*.tar.gz "$dist"/*.deb "$dist"/*.rpm; do
	[ -s "$f.sbom.json" ] || [ "${SKIP_SBOM:-}" = 1 ] || fail "no SBOM for $(basename "$f")"
done
for a in amd64 arm64; do
	list=$(tar -tzf "$dist/vmsctl_${version#v}_linux_$a.tar.gz")
	echo "$list" | grep -qx vmsctl || fail "no binary in the $a archive"
done
if command -v dpkg-deb >/dev/null 2>&1; then
	for a in amd64 arm64; do
		contents=$(dpkg-deb --contents "$dist"/vmsctl_*_"$a".deb)
		echo "$contents" | grep -q ' \./usr/bin/vmsctl$' || fail "no /usr/bin/vmsctl in the $a .deb"
		! echo "$contents" | grep -q '/usr/bin/hostlint' || fail "the $a .deb still has /usr/bin/hostlint (removed in v1.0.0, ADR 0017)"
		[ "$(dpkg-deb --field "$dist"/vmsctl_*_"$a".deb Architecture)" = "$a" ] || fail "the $a .deb has another architecture"
	done
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

VMSCTL_DOWNLOAD_URL="file://$dist" sh "$root/install.sh" -v "$version" -b "$tmp/bin"
"$tmp/bin/vmsctl" version | grep -qF "$version" || fail "the installed vmsctl is not $version"

mkdir "$tmp/tampered"
cp "$dist/checksums.txt" "$dist/vmsctl_${version#v}_linux_$arch.tar.gz" "$tmp/tampered/"
# With the signature too, so that a release run (with cosign) fails on the
# checksum, not on a missing file.
[ ! -e "$dist/checksums.txt.sigstore.json" ] || cp "$dist/checksums.txt.sigstore.json" "$tmp/tampered/"
printf x >>"$tmp/tampered/vmsctl_${version#v}_linux_$arch.tar.gz"
if VMSCTL_DOWNLOAD_URL="file://$tmp/tampered" sh "$root/install.sh" -v "$version" -b "$tmp/bin2" 2>"$tmp/tamper.log"; then
	fail "install.sh installed a tampered archive"
fi
# It must fail on the checksum, not on something else.
grep -q 'does not match its SHA-256' "$tmp/tamper.log" || {
	cat "$tmp/tamper.log" >&2
	fail "install.sh refused the tampered archive for another reason than its SHA-256"
}
[ ! -e "$tmp/bin2/vmsctl" ] || fail "install.sh left a tampered binary behind"
# A signature that cosign does not verify is refused, whatever cosign it is; one too old to read it is named as the reason.
mkdir "$tmp/signed" "$tmp/fake"
cp "$dist/checksums.txt" "$dist/vmsctl_${version#v}_linux_$arch.tar.gz" "$tmp/signed/"
echo '{}' >"$tmp/signed/checksums.txt.sigstore.json"
cat >"$tmp/fake/cosign" <<'EOF'
#!/bin/sh
[ "$1" = version ] || exit 1
printf 'cosign: A tool for signing\n\nGitVersion:    %s\nGoVersion:     go1.99.0\n' "$FAKE_COSIGN"
EOF
chmod 0755 "$tmp/fake/cosign"
for v in v1.13.6 v2.0.0 v2.4.1 2.4.1 v2.4.2 v2.10.0 v3.0.1 v10.0.0 v0.0.0-20261201120000-abcdef123456 devel ''; do
	case $v in
	v1.* | v2.0.* | *2.4.1*) want='is too old to read this signature' ;;
	*) want='the signature of checksums.txt does not verify; not installing' ;;
	esac
	if FAKE_COSIGN=$v PATH="$tmp/fake:$PATH" VMSCTL_DOWNLOAD_URL="file://$tmp/signed" sh "$root/install.sh" -v "$version" -b "$tmp/bin4" 2>"$tmp/cosign.log"; then
		fail "install.sh installed what cosign '$v' did not verify"
	fi
	grep -qF "$want" "$tmp/cosign.log" || {
		cat "$tmp/cosign.log" >&2
		fail "install.sh did not say '$want' with cosign '$v'"
	}
	[ ! -e "$tmp/bin4" ] || fail "install.sh left something behind with cosign '$v'"
done
# A directory it cannot write to is refused before anything is downloaded (as root every directory is writable).
if [ "$(id -u)" != 0 ]; then
	mkdir "$tmp/readonly" && chmod 0555 "$tmp/readonly"
	if VMSCTL_DOWNLOAD_URL="file://$tmp/nothing-here" sh "$root/install.sh" -v "$version" -b "$tmp/readonly" 2>"$tmp/bindir.log"; then
		fail "install.sh installed into a directory it cannot write to"
	fi
	if ! grep -q 'cannot write to' "$tmp/bindir.log" || grep -q '^install.sh: downloading ' "$tmp/bindir.log"; then
		cat "$tmp/bindir.log" >&2
		fail "install.sh did not refuse a directory it cannot write to before downloading"
	fi
fi
# A version is made of what a release tag is made of: it ends up in a URL.
for bad in 'v1/../../evil' 'v1?x' 'latest' 'v1.2.3/../../evil' 'v1.2.3?x' 'v1.2.3 x'; do
	if sh "$root/install.sh" -v "$bad" -b "$tmp/bin3" 2>"$tmp/version.log"; then
		fail "install.sh accepted the version $bad"
	fi
	grep -q 'not a release version' "$tmp/version.log" || fail "install.sh did not reject the version $bad as such"
done
# A version without -v is not taken for the latest release.
if sh "$root/install.sh" "$version" -b "$tmp/bin3" 2>"$tmp/args.log"; then
	fail "install.sh ignored an argument it does not know"
fi
grep -q "unexpected argument: $version (a version is given with -v)" "$tmp/args.log" || fail "install.sh did not name the argument it does not know"
[ ! -e "$tmp/bin3" ] || fail "install.sh installed something in spite of an argument it does not know"
echo "release artifacts OK"
