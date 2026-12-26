package collect

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The files a collector reads come from the scanned host, so any content must
// give facts or an error: no panic, and no long hang. Each fuzz target puts the
// fuzzed bytes in one file of an otherwise real tree and runs a collector.

// loadTree reads testdata/<name> into a map from host path to content.
func loadTree(tb testing.TB, name string) map[string]string {
	tb.Helper()
	root := filepath.Join("testdata", name)
	files := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files["/"+filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator)))] = string(data)
		return nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	return files
}

// fuzzCollector runs c on a tree where hostPath holds the fuzzed bytes. The
// seeds are the real files of the trees that have one.
func fuzzCollector(f *testing.F, c engine.Collector, hostPath string, trees ...string) {
	f.Helper()
	fuzzHost(f, c.Name(), func(ctx context.Context, h *hostfs.Host) time.Duration {
		_, _ = c.Collect(ctx, h) // facts or an error, never a panic
		return 0
	}, hostPath, trees...)
}

// fuzzShellEnv is the same for the startup files. Following those that run each other takes time, up to
// maxShellWork: with the race detector on a slow machine, about a second for a million units. What is not counted has
// no such allowance.
func fuzzShellEnv(f *testing.F, hostPath string, trees ...string) {
	f.Helper()
	fuzzHost(f, "shell_env", func(ctx context.Context, h *hostfs.Host) time.Duration {
		s := newShellScanner(ctx, h.FS)
		_, _ = s.collect()
		return time.Duration(s.work) * 2 * time.Microsecond
	}, hostPath, trees...)
}

// fuzzHost calls run, which returns how much longer than two seconds it may take.
func fuzzHost(f *testing.F, collector string, run func(context.Context, *hostfs.Host) time.Duration, hostPath string, trees ...string) {
	f.Helper()
	var base map[string]string
	for _, name := range trees {
		tree := loadTree(f, name)
		if data, ok := tree[hostPath]; ok {
			f.Add([]byte(data))
		}
		if base == nil {
			base = tree
		}
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		m := hostfs.NewMemFS()
		for p, content := range base {
			m.AddFile(p, content, 0o644, 0, 0)
		}
		m.AddFile(hostPath, string(data), 0o644, 0, 0)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		start := time.Now()
		more := run(ctx, hostfs.NewTestHost(m, nil, false))
		if d := time.Since(start); d > 2*time.Second+more {
			t.Errorf("%s took %v on %d bytes, not %v", collector, d, len(data), 2*time.Second+more)
		}
	})
}

// addShellSeeds adds blocks past the limit of what is inside each other, files
// that read themselves and names that only variables tell.
func addShellSeeds(f *testing.F) {
	for _, file := range []string{"/etc/profile", "/etc/profile.d/vmsctl-fuzz.sh"} {
		f.Add([]byte(strings.Repeat("{\n", 1100) + ". " + file + "\n" + strings.Repeat("}\n", 1100)))
		f.Add([]byte("D=" + strings.TrimSuffix(file, "e") + "\nfor x in e h; do . $D$x; done\nfor f in /etc/pro*; do . \"$f\"; done\n"))
	}
	f.Add([]byte(strings.Repeat("a\n", 5000) + "x=" + strings.Repeat("${a:-", 1100) + "\nPATH=/bin:\\\n.:\\\n/bin\n"))
	f.Add([]byte("for"))
	f.Add([]byte("IFS=$'\\n'\nl=($(find \"/etc/profile.d\" -type f -name '*.sh'))\nfor f in \"${l[@]}\"; do . \"$f\"; D=$D:x; done\nIFS=, read -a n <<< \"$(<\"/etc/issue\")\"\nfor x in \"${n[@]}\"; do export \"${x^^}_X=$x\"; done\n"))
	f.Add([]byte("p() { local IFS=:; local V=${2:-PATH} N d; for d in ${!V}; do N=${N:+$N:}$d; done; export $V=\"$N\"; }\np /a\np /b\n"))
}

// A line that the rule before #633 reported never passes: dotAsWritten finds each.
// That rule took the word in ${X:-word} and commands for text, and a quote or ` for the start of an entry.
func FuzzShellEnvAsWritten(f *testing.F) {
	for _, line := range []string{"export PATH=.:$PATH", `x="a PATH=:b"; PATH=/a:"$X"`, "PATH+=:.:/x", "(PATH=${X:-.}:a)", "PATH=$(a:b):.:c PATH=::", "PATH=${PATH/#/.:}/x:/y", "PATH=${a[0]:-.:/b}/c:$PATH", "PATH=` PATH=:0"} {
		f.Add(line)
	}
	wordRe := regexp.MustCompile("\\$\\{\\w+:?[-=+?]|\\$\\(|`|[<>]\\(")
	f.Fuzz(func(t *testing.T, line string) {
		if strings.Contains(line, "\n") || strings.Contains(line, "$[") { // arithmetic, in which a : is no separator
			return
		}
		env := &ShellEnv{}
		for _, m := range pathRe.FindAllStringSubmatch(line, -1) {
			value := strings.NewReplacer(`"`, "", "'", "").Replace(m[1])
			if wordRe.MatchString(value) {
				value = strings.ReplaceAll(withoutCommands(value), "`", "$")
			}
			env.Path = append(env.Path, ShellValue{Value: value})
		}
		if writtenFirst(env) && !dotAsWritten(line) {
			t.Errorf("%q", line)
		}
	})
}

func FuzzShellEnvProfile(f *testing.F) {
	addShellSeeds(f)
	fuzzShellEnv(f, "/etc/profile", "debian-12", "rocky-9")
}

func FuzzShellEnvProfileD(f *testing.F) {
	addShellSeeds(f)
	fuzzShellEnv(f, "/etc/profile.d/vmsctl-fuzz.sh", "rocky-9")
}

// addPAMSeeds adds the lines that libpam puts together, or splits, in a way of its own.
func addPAMSeeds(f *testing.F) {
	for _, text := range []string{
		"\\\n\n", "\\\n# old\nauth required pam_deny.so\n", "  \\\n\\\n   \n", "auth sufficient pam_unix.so \\\n\nauth required pam_deny.so\n",
		"auth sufficient pam_unix.so \\", "auth [default=die\\] pam_unix.so [a b]\r\n", "\r\n",
	} {
		f.Add([]byte(text))
	}
}

func FuzzPAMCommonAuth(f *testing.F) {
	addPAMSeeds(f)
	fuzzCollector(f, pamCollector{}, "/etc/pam.d/common-auth", "debian-12")
}

func FuzzPAMSSHD(f *testing.F) {
	addPAMSeeds(f)
	fuzzCollector(f, pamCollector{}, "/etc/pam.d/sshd", "debian-12")
}

func FuzzPAMPwquality(f *testing.F) {
	fuzzCollector(f, pamCollector{}, "/etc/security/pwquality.conf", "debian-12")
}

func FuzzPAMFaillock(f *testing.F) {
	fuzzCollector(f, pamCollector{}, "/etc/security/faillock.conf", "debian-12")
}

func FuzzSSHDConfig(f *testing.F) {
	fuzzCollector(f, sshdCollector{}, "/etc/ssh/sshd_config", "rocky-9", "rocky-8")
}

func FuzzLoginDefs(f *testing.F) {
	fuzzCollector(f, loginDefsCollector{}, "/etc/login.defs", "debian-12", "rocky-9")
}

func FuzzPasswd(f *testing.F) {
	fuzzCollector(f, accountsCollector{}, "/etc/passwd", "debian-12")
}

func FuzzInetdConf(f *testing.F) {
	fuzzCollector(f, servicesCollector{}, "/etc/inetd.conf", "debian-12")
}

func FuzzGroup(f *testing.F) {
	fuzzCollector(f, accountsCollector{}, "/etc/group", "debian-12", "rocky-9")
}

func FuzzHomesPasswd(f *testing.F) {
	fuzzCollector(f, homesCollector{}, "/etc/passwd", "debian-12", "rocky-9")
}

func FuzzXinetdConf(f *testing.F) {
	f.Add([]byte("defaults\n{\n\tdisabled = telnet\n}\nincludedir /etc/xinetd.d\ninclude /etc/xinetd.extra\nservice telnet\n{\n\tdisable = no\n\tserver = /usr/sbin/in.telnetd\n}\n"))
	fuzzCollector(f, servicesCollector{}, "/etc/xinetd.conf", "debian-12")
}

func FuzzDpkgStatus(f *testing.F) {
	f.Add([]byte("Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2\n\nPackage: x\nStatus: deinstall ok config-files\n"))
	f.Add([]byte("Package: \nStatus:\n\n\n\nPackage"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = parseDpkg("/var/lib/dpkg/status", data)
	})
}

func FuzzApkInstalled(f *testing.F) {
	f.Add([]byte("C:Q1abc=\nP:a\nV:1-r0\nA:x86_64\nF:bin\nR:a\na:0:0:755\nf:s\n\nP:b\nV:2-r1\n\n"))
	f.Add([]byte("P:\nV:\n\n\n\nP:a\nP:b"))
	fuzzCollector(f, packagesCollector{}, apkDatabases[0], "alpine-3.22", "alpine-3.23")
}

func FuzzProcNet(f *testing.F) {
	f.Add([]byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n"))
	f.Add([]byte("header\n0: 0100007F:1F90 00000000:0000 07 x x x x 0 0 1\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = parseProcNet("/proc/net/tcp", "tcp", data)
		_, _ = parseProcNet("/proc/net/udp6", "udp", data)
	})
}

func FuzzMountinfo(f *testing.F) {
	f.Add([]byte(mountinfoSeed))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = hostfs.ParseMountinfo(data, "/")
		_, _ = hostfs.ParseMountinfo(data, "/scan")
	})
}

const mountinfoSeed = `596 433 0:69 / / rw,relatime master:179 - overlay overlay rw,lowerdir=/a:/b
605 596 254:1 /docker/volumes/data /srv/my\040data rw,relatime - ext4 /dev/vda1 rw
606 596 0:80 / /mnt/share rw,relatime - nfs4 server:/export rw,vers=4.2
`

func FuzzSysctl(f *testing.F) {
	fuzzCollector(f, sysctlCollector{}, "/etc/sysctl.d/10-kernel-hardening.conf", "sysctl-ubuntu-24.04", "sysctl-rocky-9")
}

func FuzzAuditRules(f *testing.F) {
	fuzzCollector(f, auditCollector{}, "/etc/audit/rules.d/stig.rules", "audit/stig-ubuntu-22.04", "audit/stig-rhel-9")
}

func FuzzAuditdConf(f *testing.F) {
	fuzzCollector(f, auditdCollector{}, "/etc/audit/auditd.conf", "audit/rocky-9", "audit/ubuntu-22.04")
}

func FuzzSelinuxConfig(f *testing.F) {
	fuzzCollector(f, macCollector{}, "/etc/selinux/config", "mac/rocky-9", "mac/amazonlinux-2023", "mac/centos-7")
}
