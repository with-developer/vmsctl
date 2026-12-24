#!/bin/sh
# What exportfs makes of each line of cases.txt, for TestNFSExportsAsExportfs. In a line, \n,
# \r, \t and \\ are a newline, a carriage return, a tab and a backslash. The output, exportfs.txt,
# was the same with nfs-utils 2.8.3 (Debian 13), 2.5.4 (Rocky Linux 9) and 1.3.0 (CentOS 7).
#
#   docker run --rm -v "$PWD":/c:ro debian:13 sh -c \
#     'apt-get update && apt-get install -y nfs-kernel-server; sh /c/capture.sh' > exportfs.txt
#
# "= " starts a case, "< " is a line of /var/lib/nfs/etab, and "! " an error of exportfs, but for
# the ones about a file system that the container cannot export.
echo "hosts: files" >/etc/nsswitch.conf
mkdir -p /srv/a\ b /srv/a\ c /srv/a\ d
cd / || exit 1
while IFS= read -r line; do
	printf '= %s\n' "$line"
	printf '%b' "$line" >/etc/exports
	: >/var/lib/nfs/etab
	exportfs -ra >/dev/null 2>/tmp/err
	sed 's/^/< /' /var/lib/nfs/etab
	grep -Ev 'No options for|No host name|subtree_check|default (behaviour|has changed)|Failed to stat|support NFS export|requires fsid|not permitted|not a mountpoint|Cannot register|^$|No such file|qword_eol' /tmp/err | sed 's/^/! /'
done <"$(dirname "$0")/cases.txt"
