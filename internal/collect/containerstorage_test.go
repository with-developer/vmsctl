package collect

import (
	"hash/crc32"
	"path"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The storage of engines as they make it, seen with Docker 29, Podman 6 and k3s 1.36: the names, owners and modes. Each has an image
// with su, a directory that anyone can write and files of an account that only the image has.
func dockerRoot(m *hostfs.MemFS, dir string, gid int64) *hostfs.MemFS {
	m.AddDir(dir, 0o710, 0, gid).AddDir(dir+"/image", 0o700, 0, 0).AddDir(dir+"/containers", 0o710, 0, gid).
		AddDir(dir+"/volumes", 0o701, 0, 0).AddFile(dir+"/volumes/metadata.db", "", 0o600, 0, 0).AddFile(dir+"/volumes/pg/_data/base", "", 0o600, 999, 999).
		AddDir(dir+"/overlay2", 0o710, 0, gid)
	return containerImage(m, dir+"/overlay2/x/diff", 0)
}

func podmanRoot(m *hostfs.MemFS, dir string, uid, gid, sub int64) *hostfs.MemFS {
	m.AddDir(dir, 0o700, uid, gid).AddFile(dir+"/storage.lock", "", 0o644, uid, gid).AddDir(dir+"/overlay-layers", 0o700, uid, gid).
		AddDir(dir+"/overlay", 0o755, uid, gid).AddDir(dir+"/overlay/x", 0o700, uid, gid).AddDir(dir+"/overlay/x/diff", 0o755, uid, gid).
		AddDir(dir+"/volumes", 0o700, uid, gid).AddDir(dir+"/volumes/pg/_data", 0o700, sub+998, sub+998)
	containerImage(m, dir+"/overlay/x/diff", sub)
	return m.SetOwner(dir+"/overlay/x/diff/bin/su", uid, gid).SetOwner(dir+"/overlay/x/diff/open", uid, gid)
}

func containerdRoot(m *hostfs.MemFS, dir string) *hostfs.MemFS {
	m.AddDir(dir+"/io.containerd.snapshotter.v1.overlayfs", 0o700, 0, 0)
	return containerImage(m, dir+"/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs", 0)
}

func containerImage(m *hostfs.MemFS, dir string, sub int64) *hostfs.MemFS {
	return m.AddFile(dir+"/bin/su", "", 0o4755, sub, sub).AddDir(dir+"/open", 0o777, sub, sub).AddFile(dir+"/var/lib/pg", "", 0o600, sub+999, sub+999)
}

func TestFilesystemContainerStorage(t *testing.T) {
	t.Parallel()
	const share = "/home/alice/.local/share"
	private := func(m *hostfs.MemFS) *hostfs.MemFS {
		return m.AddDir("/home/alice", 0o750, 1000, 1000).AddDir("/home/alice/.local", 0o700, 1000, 1000)
	}
	for _, tt := range []struct {
		name     string
		setup    func(m *hostfs.MemFS)
		setid    string // the paths of what is listed, besides /usr/bin
		open     string // of world_writable
		unowned  string
		excluded string // the ends of what is said not to be walked
	}{
		{name: "Docker with a data-root", setup: func(m *hostfs.MemFS) { dockerRoot(m, "/data/docker", 0) },
			excluded: "/data/docker/overlay2 (container storage), /data/docker/volumes (container storage)"},
		{name: "Docker with a data-root and userns-remap", setup: func(m *hostfs.MemFS) {
			m.AddDir("/data/docker", 0o710, 0, 165536)
			dockerRoot(m, "/data/docker/165536.165536", 165536)
		}, excluded: "/data/docker/165536.165536/containers (container storage), /data/docker/165536.165536/overlay2 (container storage), /data/docker/165536.165536/volumes (container storage)"},
		{name: "a data-root that holds other things", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/srv", 0)
			m.AddFile("/srv/www/sh", "", 0o4755, 0, 0).AddFile("/srv/lost", "", 0o644, 1500, 1500)
		}, setid: "/srv/www/sh", unowned: "/srv/lost", excluded: "/srv/overlay2 (container storage), /srv/volumes (container storage)"},
		{name: "Podman with a graphroot", setup: func(m *hostfs.MemFS) { podmanRoot(m, "/data/containers", 0, 0, 0) },
			excluded: "/data/containers/overlay (container storage), /data/containers/volumes (container storage)"},
		{name: "Docker without a directory of images, as with the images of containerd", setup: func(m *hostfs.MemFS) {
			m.AddDir("/data/docker", 0o710, 0, 0).AddDir("/data/docker/containers", 0o710, 0, 0).AddFile("/data/docker/engine-id", "", 0o600, 0, 0).AddDir("/data/docker/buildkit", 0o711, 0, 0).
				AddFile("/data/docker/volumes/pg/_data/base", "", 0o600, 999, 999)
		}, excluded: "/data/docker/buildkit (container storage), /data/docker/containers (container storage), /data/docker/volumes (container storage)"},
		{name: "k3s", setup: func(m *hostfs.MemFS) {
			m.AddDir("/var/lib/rancher/k3s/agent", 0o700, 0, 0)
			containerdRoot(m, "/var/lib/rancher/k3s/agent/containerd").
				AddDir("/var/lib/kubelet/pods", 0o750, 0, 0).AddFile("/var/lib/kubelet/pods/x/volumes/tmp/key", "", 0o666, 1001, 0)
		}, excluded: "/var/lib/kubelet/pods (container storage), /var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs (container storage)"},
		{name: "the state of containerd, where others can enter", setup: func(m *hostfs.MemFS) {
			const run = "/run/containerd/io.containerd.runtime.v2.task"
			m.AddDir(run, 0o711, 0, 0).AddDir(run+"/moby", 0o711, 0, 0).AddDir(run+"/moby/x", 0o700, 0, 0).AddFile(run+"/moby/x/bootstrap.json", "", 0o666, 0, 0).
				AddDir("/run/containerd/io.containerd.grpc.v1.cri/x/shm", 0o1777, 0, 0).AddFile("/run/containerd/io.containerd.grpc.v1.cri/x/shm/a", "", 0o600, 999, 999).
				AddFile("/run/containerd/io.containerd.grpc.v1.cri/x/shm/b", "", 0o4755, 1000, 1000).AddDir("/run/containerd/io.containerd.grpc.v1.cri/x/shm/c", 0o700, 1000, 1000)
		}, setid: "/run/containerd/io.containerd.grpc.v1.cri/x/shm/b", open: "/run/containerd/io.containerd.grpc.v1.cri/x/shm",
			excluded: "without files that have no account), /run/containerd/io.containerd.runtime.v2.task (container storage: walked where others can enter, without files that have no account), /run/containerd/io.containerd.runtime.v2.task/moby/x (container storage)"},
		{name: "rootless Podman", setup: func(m *hostfs.MemFS) {
			podmanRoot(private(m), share+"/containers/storage", 1000, 1000, 524288)
		}, excluded: "/overlay (container storage of a user: walked, without the files of that user), " + share + "/containers/storage/volumes (container storage of a user: walked, without the files of that user)"},

		{name: "rootless Docker in a home of the mode of Ubuntu", setup: func(m *hostfs.MemFS) {
			m.AddDir("/home/alice", 0o750, 1000, 1000)
			dir := share + "/docker"
			dockerRoot(m, dir, 1000).SetOwner(dir, 1000, 1000).SetOwner(dir+"/overlay2", 1000, 1000).SetOwner(dir+"/volumes", 1000, 1000).SetOwner(dir+"/containers", 1000, 1000).
				SetOwner(dir+"/volumes/pg/_data/base", 525286, 525286).SetOwner(dir+"/overlay2/x/diff/var/lib/pg", 525286, 525286).
				SetOwner(dir+"/overlay2/x/diff/bin/su", 1000, 1000).SetOwner(dir+"/overlay2/x/diff/open", 1000, 1000)
		}, excluded: share + "/docker/volumes (container storage of a user: walked, without the files of that user)"},
		{name: "a home that the members of a group can enter", setup: func(m *hostfs.MemFS) {
			m.AddDir("/home/alice", 0o750, 1000, 1000).AddFile("/etc/group", fsGroup+"alice:x:1000:bob\nbob:x:1001:\n", 0o644, 0, 0).
				AddDir("/home/alice/io.containerd.x", 0o755, 1000, 1000).AddFile("/home/alice/io.containerd.x/sh", "", 0o4755, 1000, 1000)
		}, setid: "/home/alice/io.containerd.x/sh"},

		{name: "the storage of a user where only another user can enter", setup: func(m *hostfs.MemFS) {
			m.AddDir("/home/bob", 0o700, 1001, 1001).AddDir("/home/bob/io.containerd.x", 0o755, 1000, 1000).AddFile("/home/bob/io.containerd.x/sh", "", 0o4755, 1000, 1000)
		}, setid: "/home/bob/io.containerd.x/sh"},

		// Nothing can be hidden in what is, or looks like, container storage.
		{name: "files of root and of another account in the storage of a user", setup: func(m *hostfs.MemFS) {
			dir := share + "/containers/storage"
			podmanRoot(private(m), dir, 1000, 1000, 524288).AddFile(dir+"/overlay/sh", "", 0o4755, 0, 0).AddFile(dir+"/overlay/bob", "", 0o6755, 1001, 1001).
				AddFile(dir+"/overlay/lost", "", 0o644, 1500, 1500)
		}, setid: share + "/containers/storage/overlay/bob, " + share + "/containers/storage/overlay/sh", unowned: share + "/containers/storage/overlay/lost",
			excluded: "(container storage of a user: walked, without the files of that user)"},
		{name: "the storage of a user that others can enter", setup: func(m *hostfs.MemFS) {
			podmanRoot(m, "/srv/alice", 1000, 1000, 524288).AddDir("/srv/alice", 0o755, 1000, 1000).AddDir("/srv/alice/overlay/x", 0o755, 1000, 1000)
		}, setid: "/srv/alice/overlay/x/diff/bin/su", open: "/srv/alice/overlay/x/diff/open", excluded: "/srv/alice/volumes (container storage of a user: walked, without the files of that user)"},
		{name: "a user's directories of containerd's names", setup: func(m *hostfs.MemFS) {
			m.AddDir("/home/alice/io.containerd.x", 0o711, 1000, 1000).AddFile("/home/alice/io.containerd.x/sh", "", 0o4755, 1000, 1000).
				AddDir("/tmp/io.containerd.y", 0o755, 0, 0).AddFile("/tmp/io.containerd.y/sh", "", 0o4755, 0, 0)
		}, setid: "/home/alice/io.containerd.x/sh, /tmp/io.containerd.y/sh"},
		{name: "a directory of root below one that a user can change", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/home/alice/docker", 0).SetOwner("/home/alice", 1000, 1000)
		}, setid: "/home/alice/docker/overlay2/x/diff/bin/su", open: "/home/alice/docker/overlay2/x/diff/open",
			unowned: "/home/alice/docker/overlay2/x/diff/var/lib/pg, /home/alice/docker/volumes/pg/_data/base"},
		{name: "the storage of root that everyone can enter", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddDir("/data/docker", 0o711, 0, 0).AddDir("/data/docker/overlay2", 0o711, 0, 0).
				AddFile("/data/docker/overlay2/x/diff/open/mine", "", 0o4755, 1000, 1000)
		}, setid: "/data/docker/overlay2/x/diff/bin/su, /data/docker/overlay2/x/diff/open/mine", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "the storage of root that a group can enter", setup: func(m *hostfs.MemFS) {
			m.AddDir("/data/x", 0o750, 0, 1000)
			containerdRoot(m, "/data/x").AddDir("/data/x/io.containerd.snapshotter.v1.overlayfs", 0o710, 0, 1000)
		}, setid: "/data/x/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/bin/su", open: "/data/x/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/open",
			excluded: "without files that have no account)"},
		{name: "an account in the group root", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/group", "root:x:0:bob\nalice:x:1000:\ntty:x:5:\nbob:x:1001:\n", 0o644, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		// Who is in the group root is read as for the homes.
		{name: "the line #root:x:0:bob", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/group", fsGroup+"#root:x:0:bob\n", 0o644, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "the line +wheel:x::bob", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/group", fsGroup+"+wheel:x::bob\n", 0o644, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "the line root:x: 0:bob", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/group", fsGroup+"root:x: 0:bob\n", 0o644, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "an account with the group root after a blank", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/passwd", fsPasswd+"eve:x:1500: 0::/:/bin/sh\n", 0o644, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "a member of the group root in gshadow", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/gshadow", "root:*::alice\n", 0o640, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "a password of the group root", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/gshadow", "root:$6$saltsalt$0123456789abcdef::\n", 0o640, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "a group file that is not understood", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/group", fsGroup+"root:x:zero:bob\n", 0o644, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "groups of LDAP", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/nsswitch.conf", "passwd: files sss\ngroup: files sss ldap\n", 0o644, 0, 0).AddFile("/etc/sssd/sssd.conf", "", 0o600, 0, 0)
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "groups of SSSD, which never has the group root", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/nsswitch.conf", "passwd: files sss\ngroup: files sss\n", 0o644, 0, 0).AddFile("/etc/sssd/sssd.conf", "", 0o600, 0, 0).AddFile("/etc/gshadow", "root:*::\n", 0o640, 0, 0)
		}, excluded: "/data/docker/overlay2 (container storage), /data/docker/volumes (container storage)"},
		{name: "a member of a user's group in gshadow", setup: func(m *hostfs.MemFS) {
			m.AddDir("/home/alice", 0o750, 1000, 1000).AddFile("/etc/gshadow", "alice:!::bob\n", 0o640, 0, 0).
				AddDir("/home/alice/io.containerd.x", 0o755, 1000, 1000).AddFile("/home/alice/io.containerd.x/sh", "", 0o4755, 1000, 1000)
		}, setid: "/home/alice/io.containerd.x/sh"},
		{name: "the stock accounts of Red Hat in the group root", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).AddFile("/etc/passwd", fsPasswd+"operator:x:11:0:operator:/root:/sbin/nologin\nsync:x:5:0:sync:/sbin:/bin/sync\n", 0o644, 0, 0)
		}, excluded: "/data/docker/volumes (container storage)"},
		{name: "an ACL on the storage of root", setup: func(m *hostfs.MemFS) {
			dockerRoot(m, "/data/docker", 0).SetACL("/data/docker", hostfs.ACL{}).SetACL("/data/docker/overlay2", hostfs.ACL{})
		}, setid: "/data/docker/overlay2/x/diff/bin/su", open: "/data/docker/overlay2/x/diff/open",
			excluded: "without files that have no account), /data/docker/volumes (container storage: walked where others can enter, without files that have no account)"},
		{name: "programs of other groups in the storage of a user", setup: func(m *hostfs.MemFS) {
			dir := share + "/containers/storage"
			podmanRoot(private(m), dir, 1000, 1000, 524288).AddFile(dir+"/overlay/root", "", 0o2755, 1000, 0).AddFile(dir+"/overlay/tty", "", 0o2755, 1000, 5).
				AddFile(dir+"/overlay/own", "", 0o2755, 1000, 1000).AddFile(dir+"/overlay/sub", "", 0o2755, 1000, 524330)
		}, setid: share + "/containers/storage/overlay/root, " + share + "/containers/storage/overlay/tty", excluded: "without the files of that user)"},
		{name: "names of an engine without its files", setup: func(m *hostfs.MemFS) {
			m.AddDir("/opt/app", 0o700, 0, 0)
			containerImage(m, "/opt/app/overlay2", 0)
			containerImage(m, "/opt/app/overlay", 0)
		}, setid: "/opt/app/overlay/bin/su, /opt/app/overlay2/bin/su", open: "/opt/app/overlay/open, /opt/app/overlay2/open", unowned: "/opt/app/overlay/var/lib/pg, /opt/app/overlay2/var/lib/pg"},

		// IDs without a name that belong to someone.
		{name: "subordinate IDs", setup: func(m *hostfs.MemFS) {
			// the data of a rootless container, after "podman unshare chown 999:999 /srv/pg" or a volume with ":U"
			m.AddDir("/srv/pg", 0o700, 525286, 525286).AddFile("/srv/pg/base", "", 0o600, 525286, 525286)
			m.AddFile("/home/alice/data", "", 0o600, 524288, 589823).AddFile("/home/alice/not", "", 0o600, 524288, 589824).
				AddFile("/home/alice/gone", "", 0o600, 700000, 700000).AddFile("/home/alice/low", "", 0o600, 1501, 1501)
		}, unowned: "/home/alice/gone, /home/alice/low, /home/alice/not"},
		{name: "DynamicUser", setup: func(m *hostfs.MemFS) {
			for _, d := range []string{"/var/lib/private", "/var/log/private", "/run/private", "/tmp/systemd-private-1-app.service-x"} {
				m.AddDir(d, 0o700, 0, 0).AddFile(d+"/app/state", "", 0o600, 61842, 61842)
			}
			m.AddFile("/var/lib/private/old", "", 0o600, 1500, 1500).AddFile("/srv/private/state", "", 0o600, 61842, 61842).
				AddDir("/var/cache/private", 0o755, 0, 0).AddFile("/var/cache/private/state", "", 0o600, 61842, 61842).
				AddFile("/run/app/pid", "", 0o644, 61843, 61843).AddFile("/srv/left", "", 0o644, 61843, 61843).AddFile("/var/lib/private/app/group", "", 0o600, 61842, 5).
				AddFile("/run/systemd/dynamic-uid/61843", "app", 0o600, 0, 0).
				AddFile("/var/lib/private/app/sh", "", 0o4755, 61842, 61842)
		}, setid: "/var/lib/private/app/sh", unowned: "/srv/left, /srv/private/state, /var/cache/private/state, /var/lib/private/old"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := fsTree().
				AddFile("/etc/passwd", fsPasswd+"bob:x:1001:1001::/home/bob:/bin/bash\ndockremap:x:101:101::/home/dockremap:/bin/false\n", 0o644, 0, 0).
				AddFile("/etc/group", fsGroup+"bob:x:1001:\ndockremap:x:101:\n", 0o644, 0, 0).
				AddFile("/etc/subuid", "dockremap:165536:65536\n1000:524288:65536\nremoved:700000:65536\nbob:1500:10\nbad:x:y\n", 0o644, 0, 0).
				AddFile("/etc/subgid", "dockremap:165536:65536\nalice:524288:65536\nremoved:700000:65536\nbob:1500:10\n", 0o644, 0, 0)
			tt.setup(m)
			got := collectFS(t, hostfs.NewTestHost(m, nil, false))
			facts := got.Value.(*Filesystem)
			list := func(entries []FileEntry, but ...string) string {
				var out []string
			next:
				for _, e := range entries {
					for _, b := range append(but, "/usr/bin/", "/srv/open.txt", "/srv/drop", "/home/gone/", "/mnt/nfs/") {
						if strings.HasPrefix(e.Path, b) {
							continue next
						}
					}
					if e.Path != "/tmp" {
						out = append(out, e.Path)
					}
				}
				return strings.Join(out, ", ")
			}
			for _, c := range []struct{ name, got, want string }{
				{"setid", list(facts.SetID), tt.setid}, {"world_writable", list(facts.WorldWritable), tt.open}, {"unowned", list(facts.Unowned), tt.unowned},
			} {
				if c.got != c.want {
					t.Errorf("%s:\n got %s\nwant %s", c.name, c.got, c.want)
				}
			}
			const static = "/dev (walked separately), /proc (proc), /sys (sysfs), /var/lib/containerd (container storage), /var/lib/containers (container storage), /var/lib/docker (container storage)"
			excluded := strings.TrimPrefix(strings.TrimPrefix(strings.Join(facts.Excluded, ", "), static), ", ")
			if !strings.HasSuffix(excluded, tt.excluded) || (excluded == "") != (tt.excluded == "") {
				t.Errorf("excluded:\n got %s\nwant …%s", excluded, tt.excluded)
			}
			if !got.Complete || len(got.Partial) > 0 {
				t.Errorf("partial %v, skipped %v", got.Partial, got.Skipped)
			}
		})
	}
}

// aliasFS shows a directory at a second path, as a bind mount does.
type aliasFS struct {
	hostfs.FS
	at, of string
}

func (a aliasFS) ReadDir(name string) ([]hostfs.FileInfo, error) {
	from := name
	if name == a.at || strings.HasPrefix(name, a.at+"/") {
		from = a.of + strings.TrimPrefix(name, a.at)
	}
	entries, err := a.FS.ReadDir(from)
	for i := range entries {
		entries[i].Path = path.Join(name, entries[i].Name())
		entries[i].Dev, entries[i].Ino = 1, 1000+uint64(crc32.ChecksumIEEE([]byte(path.Join(from, entries[i].Name()))))
		if entries[i].Path == a.at {
			entries[i].Ino = 1000 + uint64(crc32.ChecksumIEEE([]byte(a.of)))
		}
	}
	return entries, err
}

// A volume of a user that is mounted where everyone can go is listed there.
func TestFilesystemContainerVolumeMountedElsewhere(t *testing.T) {
	t.Parallel()
	const dir = "/home/alice/.local/share/containers/storage"
	for _, at := range []string{"/a", "/srv/web"} { // before and after the storage in the walk
		m := podmanRoot(fsTree().AddDir("/home/alice", 0o700, 1000, 1000), dir, 1000, 1000, 524288).
			AddDir(dir+"/volumes/web/_data/sub", 0o755, 1000, 1000).AddFile(dir+"/volumes/web/_data/sub/open", "", 0o666, 1000, 1000).AddDir(at, 0o755, 1000, 1000)
		got := paths(collectFS(t, hostfs.NewTestHost(aliasFS{m, at, dir + "/volumes/web/_data"}, nil, false)).Value.(*Filesystem).WorldWritable)
		if !strings.Contains(got, at+"/sub/open 0666") || strings.Contains(got, dir) {
			t.Errorf("%s: world_writable = %s", at, got)
		}
	}
}

// touchyFS fails the test when what is on a network mount is touched: that hangs when the server is gone.
type touchyFS struct {
	*hostfs.MemFS
	t    *testing.T
	dead []string
}

func (f touchyFS) Lstat(name string) (hostfs.FileInfo, error) {
	for _, d := range f.dead {
		if name == d || strings.HasPrefix(name, d+"/") {
			f.t.Errorf("%s was touched", name)
		}
	}
	return f.MemFS.Lstat(name)
}

// The storage in its default place is walked only where others than root can enter it. The modes are those that Docker 29 and 18, Podman and
// containerd give: a host that has them as they come is not walked further than before.
func TestFilesystemDefaultStorage(t *testing.T) {
	t.Parallel()
	const (
		docker, podman, containerd = "/var/lib/docker", "/var/lib/containers", "/var/lib/containerd"
		image                      = docker + "/overlay2/x/diff"
		volume                     = docker + "/volumes/web/_data/sh"
	)
	stock := func(m *hostfs.MemFS) *hostfs.MemFS { return dockerRoot(m, docker, 0) }
	opened := func(m *hostfs.MemFS) *hostfs.MemFS { // for a user who works on the files of a volume
		return stock(m).AddDir(docker, 0o711, 0, 0).AddDir(docker+"/volumes", 0o755, 0, 0).AddFile(volume, "", 0o4755, 0, 0)
	}
	for _, tt := range []struct {
		name  string
		setup func(m *hostfs.MemFS)
		setid string
		quiet bool // nothing is said besides that the three directories are not walked
	}{
		{name: "no engine", setup: func(*hostfs.MemFS) {}, quiet: true},
		{name: "Docker", setup: func(m *hostfs.MemFS) { stock(m) }, quiet: true},
		{name: "Docker with userns-remap", setup: func(m *hostfs.MemFS) {
			m.AddDir(docker, 0o710, 0, 165536)
			dockerRoot(m, docker+"/165536.165536", 165536)
		}, quiet: true},
		{name: "Docker before 20.10", setup: func(m *hostfs.MemFS) {
			stock(m).AddDir(docker, 0o711, 0, 0).AddDir(docker+"/overlay2", 0o700, 0, 0).AddDir(docker+"/containers", 0o700, 0, 0).AddDir(docker+"/volumes", 0o700, 0, 0)
		}},
		{name: "Podman", setup: func(m *hostfs.MemFS) { podmanRoot(m.AddDir(podman, 0o755, 0, 0), podman+"/storage", 0, 0, 0) }},
		{name: "containerd", setup: func(m *hostfs.MemFS) { containerdRoot(m.AddDir(containerd, 0o711, 0, 0), containerd) }},
		{name: "containerd for root only", setup: func(m *hostfs.MemFS) { containerdRoot(m.AddDir(containerd, 0o700, 0, 0), containerd) }, quiet: true},
		{name: "Docker, and groups of LDAP", setup: func(m *hostfs.MemFS) {
			stock(m).AddFile("/etc/nsswitch.conf", "passwd: files ldap\ngroup: files ldap\n", 0o644, 0, 0)
		}, quiet: true},
		{name: "Docker, and groups of LDAP without a line for root in /etc/group", setup: func(m *hostfs.MemFS) {
			stock(m).AddFile("/etc/nsswitch.conf", "passwd: files ldap\ngroup: files ldap\n", 0o644, 0, 0).AddFile("/etc/group", "wheel:x:0:\nalice:x:1000:\n", 0o644, 0, 0)
		}, quiet: true},
		{name: "Docker, and a group file that is not understood", setup: func(m *hostfs.MemFS) { stock(m).AddFile("/etc/group", fsGroup+"garbage line\n", 0o644, 0, 0) }, quiet: true},
		{name: "Docker, and a passwd file that is not understood", setup: func(m *hostfs.MemFS) {
			stock(m).AddFile("/etc/passwd", fsPasswd+"x:x\n", 0o644, 0, 0)
		}, quiet: true},
		{name: "a link", setup: func(m *hostfs.MemFS) { dockerRoot(m, "/data/docker", 0); m.AddSymlink(docker, "/data/docker") }},

		{name: "a volume that was opened to users", setup: func(m *hostfs.MemFS) { opened(m) }, setid: volume},
		{name: "a volume that was opened, below a directory for root", setup: func(m *hostfs.MemFS) { opened(m).AddDir("/var/lib", 0o700, 0, 0) }, quiet: true},
		{name: "Docker 20.10.0 to 20.10.8 (CVE-2021-41091)", setup: func(m *hostfs.MemFS) { stock(m).AddDir(docker, 0o711, 0, 0).AddDir(docker+"/overlay2", 0o711, 0, 0) }, setid: image + "/bin/su"},
		{name: "a member of the group root", setup: func(m *hostfs.MemFS) {
			stock(m).AddFile("/etc/group", "root:x:0:bob\nalice:x:1000:\ntty:x:5:\n", 0o644, 0, 0)
		}, setid: image + "/bin/su"},
		{name: "a member of the group root, and a line that is not understood", setup: func(m *hostfs.MemFS) {
			stock(m).AddFile("/etc/group", "root:x:0:bob\nalice:x:1000:\ntty:x:5:\ngarbage line\n", 0o644, 0, 0)
		}, setid: image + "/bin/su"},
		{name: "a password of the group root", setup: func(m *hostfs.MemFS) {
			stock(m).AddFile("/etc/gshadow", "root:$6$saltsalt$0123456789abcdef::\n", 0o640, 0, 0)
		}, setid: image + "/bin/su"},
		{name: "an ACL", setup: func(m *hostfs.MemFS) {
			stock(m).SetACL(docker, hostfs.ACL{}).SetACL(docker+"/overlay2", hostfs.ACL{})
		}, setid: image + "/bin/su"},
		{name: "a directory of a user", setup: func(m *hostfs.MemFS) {
			m.AddDir(podman, 0o700, 1000, 1000).AddFile(podman+"/sh", "", 0o4755, 0, 0)
		}, setid: podman + "/sh"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := hostfs.NewMemFS().
				AddFile("/etc/passwd", fsPasswd+"bob:x:1001:1001::/home/bob:/bin/bash\ndockremap:x:101:101::/home/dockremap:/bin/false\n", 0o644, 0, 0).
				AddFile("/etc/group", fsGroup, 0o644, 0, 0).AddDir("/dev", 0o755, 0, 0).
				AddFile("/etc/subgid", "dockremap:165536:65536\n", 0o644, 0, 0)
			tt.setup(m)
			facts := collectFS(t, hostfs.NewTestHost(m, nil, false)).Value.(*Filesystem)
			var setid []string
			for _, e := range facts.SetID {
				setid = append(setid, e.Path)
			}
			if got := strings.Join(setid, ", "); got != tt.setid || len(facts.Unowned) > 0 {
				t.Errorf("setid = %s, want %s; unowned = %v", got, tt.setid, facts.Unowned)
			}
			const static = "/dev (walked separately), /proc (proc), /sys (sysfs), /var/lib/containerd (container storage), /var/lib/containers (container storage), /var/lib/docker (container storage)"
			if got := strings.Join(facts.Excluded, ", "); (got == static) != tt.quiet {
				t.Errorf("excluded = %s", got)
			}
		})
	}
}

func TestFilesystemDoesNotTouchNetworkMounts(t *testing.T) {
	t.Parallel()
	m := dockerRoot(fsTree(), "/data/docker", 0).AddFile("/data/docker/engine-id", "", 0o600, 0, 0).AddSymlink("/var/log", "/mnt/nfs/log")
	for _, dead := range [][]string{{"/data/docker/volumes", "/mnt/nfs"}, {"/var/log"}, {"/var/lib"}, {"/var/lib/docker", "/var/lib/containers"}} {
		h := hostfs.NewTestHost(touchyFS{m, t, dead}, nil, false)
		for _, d := range dead {
			h.Mounts = append(h.Mounts, hostfs.Mount{Path: d, Type: "nfs4"})
		}
		if got := paths(collectFS(t, h).Value.(*Filesystem).SetID); strings.Contains(got, "/data/docker") {
			t.Errorf("setid = %s", got)
		}
	}
}

// Everything is walked in an image: it can hold files anywhere.
func TestFilesystemContainerStorageInImage(t *testing.T) {
	t.Parallel()
	h := hostfs.NewTestHost(dockerRoot(fsTree(), "/data/docker", 0), nil, false)
	h.Image = true
	if got := paths(collectFS(t, h).Value.(*Filesystem).SetID); !strings.Contains(got, "/data/docker/overlay2/x/diff/bin/su") {
		t.Errorf("setid = %s", got)
	}
}

// The logs of a bind mount: the walk comes to the same directory first by another path, or does not.
func TestFilesystemLogBindMount(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, at, of string // at shows the directory of
		link         string // what /var/log is a link to, "" for none
		want         string
	}{
		{"walked before", "/var/log", "/data/log", "", "/var/log/app"},
		{"walked after", "/var/log", "/zdata/log", "", "/var/log/app"},
		{"/var is the bind mount", "/var", "/data/var", "", "/var/log/app"},
		{"a link to a bind mount", "/logs", "/data/log", "/logs", "/logs/app"},
		{"a link through a bind mount", "/logs", "/data", "/logs/log", "/logs/log/app"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", fsPasswd, 0o644, 0, 0).AddFile("/etc/group", fsGroup, 0o644, 0, 0).AddDir("/dev", 0o755, 0, 0)
		if tt.link != "" {
			m.AddSymlink("/var/log", tt.link)
		}
		dir := strings.TrimSuffix(tt.want, "/app")
		m.AddDir(tt.of+strings.TrimPrefix(dir, tt.at)+"/app", 0o777, 1000, 1000).AddDir(dir, 0o755, 0, 0).AddFile(tt.of+"/big/file", "", 0o666, 1000, 1000)
		h := hostfs.NewTestHost(aliasFS{m, tt.at, tt.of}, nil, false)
		facts := collectFS(t, h).Value.(*Filesystem)
		if got := paths(facts.LogFiles); !strings.Contains(got, tt.want+" 0777") {
			t.Errorf("%s: log_files = %q, want %s", tt.name, got, tt.want)
		}
		if c := scanChecks(t, builtinEngine(t), h)["files.log-world-writable"]; c.Status != "FAIL" {
			t.Errorf("%s: files.log-world-writable = %s (%s), want FAIL", tt.name, c.Status, c.Reason)
		}
	}
}

// The logs are where /var/log leads.
func TestFilesystemLogLink(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		setup func(m *hostfs.MemFS)
		at    string // where the logs are, "" for nowhere
	}{
		{"a directory", func(*hostfs.MemFS) {}, "/var/log"},
		{"a link", func(m *hostfs.MemFS) { m.AddSymlink("/var/log", "/data/log") }, "/data/log"},
		{"a relative link", func(m *hostfs.MemFS) { m.AddSymlink("/var/log", "../data/x/../log") }, "/data/log"},
		{"a link of /var", func(m *hostfs.MemFS) { m.AddSymlink("/var", "/data/var") }, "/data/var/log"},
		{"a link to a link", func(m *hostfs.MemFS) {
			m.AddSymlink("/var/log", "/logs").AddSymlink("/logs", "/data/log").AddDir("/data/x", 0o755, 0, 0)
		}, "/data/log"},
		{"a link to nothing", func(m *hostfs.MemFS) { m.AddSymlink("/var/log", "/data/gone") }, ""},
		{"a link to itself", func(m *hostfs.MemFS) { m.AddSymlink("/var/log", "log") }, ""},
		{"a link to the root", func(m *hostfs.MemFS) { m.AddSymlink("/var/log", "/") }, ""},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", fsPasswd, 0o644, 0, 0).AddFile("/etc/group", fsGroup, 0o644, 0, 0).
			AddDir("/dev", 0o755, 0, 0).AddDir("/data/x", 0o755, 0, 0).AddFile("/data/other/open", "", 0o666, 1000, 1000)
		tt.setup(m)
		if tt.at != "" {
			m.AddDir(tt.at+"/app", 0o777, 1000, 1000)
		}
		h := hostfs.NewTestHost(m, nil, false)
		facts := collectFS(t, h).Value.(*Filesystem)
		want := ""
		if tt.at != "" {
			want = tt.at + "/app 0777 alice:alice"
		}
		if got := paths(facts.LogFiles); got != want {
			t.Errorf("%s: log_files = %q, want %q", tt.name, got, want)
		}
		wantStatus := engine.Status("PASS")
		if tt.at != "" {
			wantStatus = "FAIL"
		}
		if c := scanChecks(t, builtinEngine(t), h)["files.log-world-writable"]; c.Status != wantStatus || tt.at != "" && len(c.Evidence) != 1 {
			t.Errorf("%s: files.log-world-writable = %s (%s, %v), want %s", tt.name, c.Status, c.Reason, c.Evidence, wantStatus)
		}
	}
}
