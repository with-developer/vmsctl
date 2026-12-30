package collect

import (
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	usualRPMDB = "/var/lib/rpm/rpmdb.sqlite"
	backEnds   = "/etc/crypto-policies/back-ends/"
	sharedFIPS = "/usr/share/crypto-policies/FIPS/"
)

// cryptoFiles is a Rocky Linux 9 after update-crypto-policies --set FIPS (testdata/crypto): its files, the links in back-ends (as a target after a NUL), and an rpm
// database with the headers of its crypto-policies and nss.
func cryptoFiles(t testing.TB) map[string]string {
	t.Helper()
	files := loadTree(t, "crypto/rocky-9")
	for name := range files {
		if p, ok := strings.CutPrefix(name, sharedFIPS); ok && p != "nss.txt" {
			files[backEnds+strings.TrimSuffix(p, ".txt")+".config"] = "\x00" + name
		}
	}
	f, err := os.Open("testdata/rocky-9-crypto-rpmdb.sqlite.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	files[usualRPMDB] = string(data)
	return files
}

// cryptoHost is that host with changes, as those of kernelHost.
func cryptoHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := cryptoFiles(t)
	maps.Copy(files, changes)
	m := hostfs.NewMemFS()
	for name, content := range files {
		if target, ok := strings.CutPrefix(content, "\x00"); !ok {
			m.AddFile(name, content, 0o644, 0, 0)
		} else if target != "" {
			m.AddSymlink(name, target)
		}
	}
	return m
}

func TestCryptoPolicyOfRocky9(t *testing.T) {
	t.Parallel()
	c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, map[string]string{fipsEnabled: "1\n"}), true)
	if len(f.Unknown)+len(f.Partial)+len(f.Skipped) != 0 || !f.Complete {
		t.Errorf("unknown %v, partial %v, skipped %v", f.Unknown, f.Partial, f.Skipped)
	}
	if len(c.NotFIPS) != 0 || len(c.WeakHashes) != 0 || c.MinRSASize != 2048 || !slices.Contains(c.Hashes, "SHAKE-256") || len(c.Hashes) != 8 {
		t.Errorf("%+v", c)
	}
	for _, tt := range []struct{ field, key, want string }{
		{"settings", "fips_enabled", "1 | /proc/sys/crypto/fips_enabled"},
		{"settings", "policy", "FIPS | /etc/crypto-policies/config"},
		{"settings", "applied", "FIPS | /etc/crypto-policies/state/current"},
		{"ssh_server", "ciphers", "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr | " + backEnds + "opensshserver.config:1"},
		{"ssh_client", "ciphers", "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr | " + backEnds + "openssh.config:1"},
		{"ssh_server", "macs", "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512 | " + backEnds + "opensshserver.config:2"},
		{"ssh_client", "macs", "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512 | " + backEnds + "openssh.config:2"},
		{"uses", "openssl", "yes | /etc/pki/tls/openssl.cnf:85"},
		{"uses", "libreswan", "not installed | no program of Libreswan"},
	} {
		if got := said(f, tt.field, tt.key, map[string]map[string]facts.Setting{"settings": c.Settings, "ssh_server": c.SSHServer, "ssh_client": c.SSHClient, "uses": c.Uses}[tt.field]); got != tt.want {
			t.Errorf("%s.%s: %s, want %s", tt.field, tt.key, got, tt.want)
		}
	}
}

func TestCryptoPolicyFIPSMode(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{"1\n": "1 | " + fipsEnabled, "0\n": "0 | " + fipsEnabled, "\x00": "0 | " + fipsEnabled + " does not exist: the kernel has no FIPS mode",
		"x\n": "? " + fipsEnabled + " has neither 0 nor 1", "": "? " + fipsEnabled + " has neither 0 nor 1", "1 1": "? " + fipsEnabled + " has neither 0 nor 1"} {
		c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, map[string]string{fipsEnabled: value}), true)
		if got := said(f, "settings", "fips_enabled", c.Settings); got != want {
			t.Errorf("%q: %s, want %s", value, got, want)
		}
	}
	c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, map[string]string{fipsEnabled: "1\n"}).SetError(fipsEnabled, fs.ErrPermission), true)
	if got := said(f, "settings", "fips_enabled", c.Settings); !strings.HasPrefix(got, "? ") {
		t.Error(got)
	}
	// A mounted root has no kernel, whatever a file there says, and the policy is known all the same.
	c, f = collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, map[string]string{fipsEnabled: "1\n"}), false)
	if got := said(f, "settings", "fips_enabled", c.Settings); !strings.HasPrefix(got, "? ") || len(f.Partial) != 0 || len(c.NotFIPS) != 0 {
		t.Errorf("%s %+v", got, f)
	}
	h := hostfs.NewTestHost(cryptoHost(t, map[string]string{fipsEnabled: "1\n"}), nil, false)
	h.Image = true
	f, err := cryptoPolicyCollector{}.Collect(context.Background(), h)
	if _, there := f.Value.(*CryptoPolicy).Settings["fips_enabled"]; err != nil || there || len(f.Unknown) != 0 {
		t.Errorf("an image: %+v %v", f, err)
	}
}

func TestCryptoPolicyConfigured(t *testing.T) {
	t.Parallel()
	const config, current = "/etc/crypto-policies/config", "/etc/crypto-policies/state/current"
	for _, tt := range []struct {
		name, config string
		want         string
	}{
		{"with a comment", "# x\n\n  fips # y\n", "FIPS"},
		{"a subpolicy", "FIPS:OSPP\n", "FIPS:OSPP"},
		{"a subpolicy on a line of its own", "FIPS\nOSPP\n", "FIPS:OSPP"},
		{"a second policy is a subpolicy", "FIPS\nLEGACY\n", "FIPS:LEGACY"},
		{"empty subpolicies", "FIPS::\n", "FIPS"},
		{"a policy first", "DEFAULT\nFIPS\n", "DEFAULT:FIPS"},
		{"nothing", "#FIPS\n", ""},
		{"no name", "FIPS hunter2\n", "another value"},
	} {
		c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, map[string]string{config: tt.config}), true)
		if got := c.Settings["policy"].Value; got != tt.want || len(f.Unknown) != 0 {
			t.Errorf("%s: %q, want %q (%v)", tt.name, got, tt.want, f.Unknown)
		}
		if (tt.want == "FIPS") != (len(c.NotFIPS) == 0) {
			t.Errorf("%s: %v", tt.name, c.NotFIPS)
		}
	}
	// Without the file, the kernel decides.
	gone := map[string]string{config: "\x00", fipsEnabled: "1", "/usr/share/crypto-policies/default-config": "DEFAULT\n"}
	c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, gone), true)
	if got := said(f, "settings", "policy", c.Settings); got != "FIPS | "+config+" does not exist, and the kernel is in FIPS mode" {
		t.Error(got)
	}
	c, f = collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, gone), false)
	if got := said(f, "settings", "policy", c.Settings); !strings.HasPrefix(got, "? ") || len(f.Partial) == 0 {
		t.Errorf("a mounted root: %s %v", got, f.Partial)
	}
	gone[fipsEnabled] = "0"
	c, f = collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, gone), true)
	if got := said(f, "settings", "policy", c.Settings); got != "DEFAULT | /usr/share/crypto-policies/default-config" {
		t.Error(got)
	}
	c, f = collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, hostfs.NewMemFS(), true)
	if c.Settings["policy"].Value != "" || len(f.Unknown) != 0 || len(c.NotFIPS) == 0 || c.Uses["openssl"].Value != "no" || c.SSHClient["macs"].Explicit {
		t.Errorf("without crypto policies: %+v %+v", c, f)
	}
	for _, file := range []string{config, current} {
		c, f = collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, nil).SetError(file, fs.ErrPermission), true)
		if len(f.Unknown) != 1 || !slices.Equal(f.Partial, []string{"not_fips"}) || len(c.NotFIPS) != 0 {
			t.Errorf("%s: %+v %v", file, f, c.NotFIPS)
		}
	}
}

func TestCryptoPolicyDump(t *testing.T) {
	t.Parallel()
	const dump = "/etc/crypto-policies/state/CURRENT.pol"
	stock := cryptoFiles(t)[dump]
	for _, tt := range []struct {
		name, dump string
		weak       string
		hashes     int
		rsa        int64
	}{
		{"SHA-1 for all", strings.Replace(stock, "\nhash = ", "\nhash = SHA1 ", 1), "SHA1 (" + dump + ":9)", 9, 2048},
		{"MD5 for one", stock + "hash@gnutls = SHA2-256 MD5\n", "MD5 (" + dump + ":38)", 8, 2048},
		{"SHA-1 for the signatures of packages", stock + "hash@RPM = SHA1\n", "", 8, 2048},
		{"MD5 for the signatures of packages", stock + "hash@rpm = MD5\n", "MD5 (" + dump + ":38)", 8, 2048},
		{"no name", stock + "hash@x = pass/word\n", "another value (" + dump + ":38)", 8, 2048},
		{"a second line", stock + "hash = SHA2-256\n", "", 1, 2048},
		{"a small key for one", stock + "min_rsa_size@openssl = 1024\n", "", 8, 1024},
		{"no number", stock + "min_rsa_size = x\n", "", 8, 0},
		{"a comment", stock + "#hash = SHA1\n#min_rsa_size = 1\n", "", 8, 2048},
		{"empty", "", "", 0, 0},
	} {
		c, _ := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, map[string]string{dump: tt.dump}), true)
		if got := strings.Join(c.WeakHashes, " "); got != tt.weak || len(c.Hashes) != tt.hashes || c.MinRSASize != tt.rsa {
			t.Errorf("%s: %q, %v, %d", tt.name, got, c.Hashes, c.MinRSASize)
		}
	}
	_, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, nil).SetError(dump, fs.ErrPermission), true)
	if !slices.Equal(f.Unknown, []string{"hashes", "weak_hashes", "min_rsa_size"}) || len(f.Partial) != 1 {
		t.Errorf("%+v", f)
	}
}

func TestCryptoPolicyUnchanged(t *testing.T) {
	t.Parallel()
	files := cryptoFiles(t)
	const (
		local = "/etc/crypto-policies/local.d/"
		state = "/etc/crypto-policies/state/"
	)
	for _, tt := range []struct {
		name    string
		changes map[string]string
		want    string // what differs; "?" when it is not known
	}{
		{"a link to another policy", map[string]string{backEnds + "openssl.config": "\x00/usr/share/crypto-policies/LEGACY/openssl.txt", "/usr/share/crypto-policies/LEGACY/openssl.txt": "x"},
			backEnds + "openssl.config leads to /usr/share/crypto-policies/LEGACY/openssl.txt"},
		{"a link by .. to another policy", map[string]string{backEnds + "openssl.config": "\x00/usr/share/crypto-policies/FIPS/../LEGACY/openssl.txt", "/usr/share/crypto-policies/LEGACY/openssl.txt": "x"},
			backEnds + "openssl.config leads to /usr/share/crypto-policies/FIPS/../LEGACY/openssl.txt"},
		{"a link that is relative", map[string]string{backEnds + "openssl.config": "\x00../../../usr/share/crypto-policies/FIPS/openssl.txt"}, ""},
		{"a link to another program", map[string]string{backEnds + "openssl.config": "\x00" + sharedFIPS + "gnutls.txt"}, backEnds + "openssl.config leads to " + sharedFIPS + "gnutls.txt"},
		{"a link to a file elsewhere", map[string]string{backEnds + "openssl.config": "\x00/srv/hunter2", "/srv/hunter2": "x"}, backEnds + "openssl.config leads to another file"},
		{"a link to nothing", map[string]string{backEnds + "openssl.config": "\x00/srv/none"}, backEnds + "openssl.config leads to another file"},
		{"a file for a link, with the same", map[string]string{backEnds + "openssl.config": files[sharedFIPS+"openssl.txt"]}, backEnds + "openssl.config is not a link to " + sharedFIPS + "openssl.txt"},
		{"a link through another", map[string]string{"/usr/share/crypto-policies/FIPS/openssl.txt": "\x00/srv/openssl", "/srv/openssl": "x"}, sharedFIPS + "openssl.txt is not the one that its package brought"},
		{"a missing link", map[string]string{backEnds + "openssl.config": "\x00"}, backEnds + "openssl.config does not exist"},
		{"another file", map[string]string{backEnds + "x.config": "x"}, backEnds + "x.config is not a file of the policy"},
		{"a file of the policy and its link that are gone", map[string]string{backEnds + "gnutls.config": "\x00", sharedFIPS + "gnutls.txt": "\x00"}, sharedFIPS + "gnutls.txt does not exist"},
		{"a file for NSS in place of the policy's", map[string]string{backEnds + "nss.config": "config=\"allow=ALL\"\n", sharedFIPS + "nss.txt": "\x00"}, sharedFIPS + "nss.txt does not exist"},
		{"a file that is gone, and changes that the rpm database may not have yet", map[string]string{backEnds + "gnutls.config": "\x00", sharedFIPS + "gnutls.txt": "\x00", usualRPMDB + "-wal": "x"}, "?"},
		{"a backup", map[string]string{backEnds + "openssl.config.bak": "x"}, backEnds + "openssl.config.bak is not a file of the policy"},
		{"an edited file of the package", map[string]string{sharedFIPS + "openssl.txt": files[sharedFIPS+"openssl.txt"] + ":RC4"}, sharedFIPS + "openssl.txt is not the one that its package brought"},
		{"an addition", map[string]string{local + "openssl-x.config": "x"}, local + "openssl-x.config adds to the file of a program"},
		{"an addition to NSS", map[string]string{local + "nss-x.config": "x"}, local + "nss-x.config adds to the file of a program"},
		{"files of local.d that nothing reads", map[string]string{local + "openssl.config": "x", local + "x-y.config": "x", local + "README": "x"}, ""},
		{"NSS was edited", map[string]string{backEnds + "nss.config": files[backEnds+"nss.config"] + "x"}, backEnds + "nss.config is not the same as " + sharedFIPS + "nss.txt and " + local + "nss-p11-kit.config"},
		{"NSS without the addition", map[string]string{backEnds + "nss.config": files[sharedFIPS+"nss.txt"]}, backEnds + "nss.config is not the same as " + sharedFIPS + "nss.txt and " + local + "nss-p11-kit.config"},
		{"NSS as a link without the addition", map[string]string{backEnds + "nss.config": "\x00" + sharedFIPS + "nss.txt"}, backEnds + "nss.config does not have what " + local + "nss-p11-kit.config adds"},
		{"the addition of the package nss was edited", map[string]string{local + "nss-p11-kit.config": "x\n", backEnds + "nss.config": files[sharedFIPS+"nss.txt"] + "x\n"},
			local + "nss-p11-kit.config is not the one that its package brought"},
		{"a host without the package nss", map[string]string{local + "nss-p11-kit.config": "\x00", backEnds + "nss.config": "\x00" + sharedFIPS + "nss.txt"}, ""},
		{"a policy of the host's own", map[string]string{"/etc/crypto-policies/policies/FIPS.pol": "x"}, "/etc/crypto-policies/policies/FIPS.pol replaces the policy of the package"},
		{"a module that nothing uses", map[string]string{"/etc/crypto-policies/policies/modules/X.pmod": "x"}, ""},
		{"another policy", map[string]string{"/etc/crypto-policies/config": "DEFAULT\n"}, "DEFAULT (/etc/crypto-policies/config)"},
		{"another policy was applied", map[string]string{state + "current": "LEGACY\n"}, "LEGACY (" + state + "current)"},
		{"the dump of another policy", map[string]string{state + "CURRENT.pol": "# Policy LEGACY dump\n"}, state + "CURRENT.pol is not that of the policy FIPS"},
		{"without the dump", map[string]string{state + "CURRENT.pol": "\x00"}, state + "CURRENT.pol does not exist"},
		{"another file in state", map[string]string{state + "x": "x"}, state + "x is not a file of the policy"},
		{"without an rpm database", map[string]string{usualRPMDB: "\x00"}, "?"},
		{"a damaged rpm database", map[string]string{usualRPMDB: files[usualRPMDB][:5000]}, "?"},
		{"a change that the rpm database may not have yet", map[string]string{sharedFIPS + "openssl.txt": "x", usualRPMDB + "-wal": "x"}, "?"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, tt.changes), false)
			got := strings.Join(c.NotFIPS, "\n")
			if len(f.Partial) > 0 {
				got += "?"
			}
			if got != tt.want {
				t.Errorf("got  %s\nwant %s\n%v", got, tt.want, f.Skipped)
			}
		})
	}
	for _, name := range []string{backEnds, local, state, sharedFIPS, backEnds + "nss.config", local + "nss-p11-kit.config", state + "CURRENT.pol", sharedFIPS + "openssl.txt", usualRPMDB} {
		_, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, nil).SetError(path.Clean(name), fs.ErrPermission), true)
		if !slices.Equal(f.Partial, []string{"not_fips"}) {
			t.Errorf("%s cannot be read: %+v", name, f)
		}
	}
	// A link through one of another user, who can lead it elsewhere tomorrow.
	m := cryptoHost(t, map[string]string{backEnds + "openssl.config": "\x00/home/alice/cur", "/home/alice/cur": "\x00" + sharedFIPS + "openssl.txt"}).SetOwner("/home/alice/cur", 1000, 1000)
	if _, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, m, true); !slices.Equal(f.Partial, []string{"not_fips"}) {
		t.Errorf("a link through one of a user: %+v", f)
	}
	// A dump that was changed after the policy was applied: what it should have is not worked out. update-crypto-policies writes it some milliseconds after the other file.
	for after, partial := range map[time.Duration]int{100 * time.Millisecond: 0, 2 * time.Second: 1, time.Minute: 1} {
		c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, nil).SetChanged(state+"CURRENT.pol", after), true)
		if len(c.NotFIPS) != 0 || len(f.Partial) != partial {
			t.Errorf("%v after: %v %+v", after, c.NotFIPS, f)
		}
	}
}

func TestCryptoPolicySSHLists(t *testing.T) {
	t.Parallel()
	const file = sharedFIPS + "openssh.txt"
	for text, want := range map[string]string{
		"Ciphers aes256-ctr\n":                                   "aes256-ctr | " + backEnds + "openssh.config:1",
		"# x\n  ciphers=aes256-ctr # y\n":                        "aes256-ctr | " + backEnds + "openssh.config:2",
		"Ciphers aes256-ctr\nMACs x\nCiphers 3des-cbc\n":         "aes256-ctr,3des-cbc | " + backEnds + "openssh.config:1",
		"#Ciphers aes256-ctr\n":                                  " | " + backEnds + "openssh.config has no line for it",
		"Ciphers\n":                                              "another value | " + backEnds + "openssh.config:1",
		"Ciphers aes256-ctr hunter2\n":                           "another value | " + backEnds + "openssh.config:1",
		"Ciphers " + strings.Repeat("aes256-ctr,", 1000) + "x\n": "another value | " + backEnds + "openssh.config:1",
		"Ciphers +3des-cbc\n":                                    "+3des-cbc | " + backEnds + "openssh.config:1",
	} {
		c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, map[string]string{file: text}), true)
		if got := said(f, "ssh_client", "ciphers", c.SSHClient); got != want {
			t.Errorf("%.40q: %s, want %s", text, got, want)
		}
	}
	c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, nil).SetError(file, fs.ErrPermission), true)
	if got := said(f, "ssh_client", "macs", c.SSHClient); !strings.HasPrefix(got, "? ") || c.SSHServer["macs"].Value == "" {
		t.Error(got)
	}
}

func TestCryptoPolicyOpenSSL(t *testing.T) {
	t.Parallel()
	const (
		line  = ".include = /etc/crypto-policies/back-ends/opensslcnf.config"
		chain = "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"
	)
	stock := cryptoFiles(t)[opensslConf]
	other := "no | " + opensslConf + ":7 includes it in a section that OpenSSL does not use for TLS"
	for _, tt := range []struct {
		name, text string
		files      map[string]string
		want       string
	}{
		{"a comment", strings.Replace(stock, line, "#"+line, 1), nil, "no | " + opensslConf + " does not include it"},
		{"another section", strings.Replace(stock, line, "[ x ]\n"+line, 1), nil, "no | " + opensslConf + ":86 includes it in a section that OpenSSL does not use for TLS"},
		{"without =", chain + ".include /etc/crypto-policies/back-ends/opensslcnf.config", nil, "yes | " + opensslConf + ":7"},
		{"quotes and a comment", chain + `.include "/etc/crypto-policies/back-ends/opensslcnf.config" # x`, nil, "yes | " + opensslConf + ":7"},
		{"a word that begins so", chain + ".included = /etc/crypto-policies/back-ends/opensslcnf.config", nil, "no | " + opensslConf + " does not include it"},
		{"another file", chain + line + ".bak", nil, "no | " + opensslConf + " does not include it"},
		{"the last line counts", chain + line + "\n[b]\nsystem_default = d\n", nil, other},
		{"a line in the other section by its name", chain + line + "\n[x]\nb::system_default = d\n", nil, other},
		{"openssl_conf in a section", "[x]\n" + strings.TrimSuffix(chain, "[c]\n") + line, nil, "no | " + opensslConf + ":7 includes it in a section that OpenSSL does not use for TLS"},
		{"a file that is included changes it", chain + line + "\n.include /etc/x.d\n", map[string]string{"/etc/x.d/1.cnf": "[b]\nsystem_default = d\n"}, other},
		{"a file there that is not read", chain + line + "\n.include /etc/x.d\n", map[string]string{"/etc/x.d/1.txt": "[b]\nsystem_default = d\n"}, "yes | " + opensslConf + ":7"},
		{"a variable", chain + line + "\n[b]\nsystem_default = $x\n", nil, "? " + opensslConf + ": system_default has a variable or quotes inside of the name"},
		{"an include by a variable", chain + line + "\n.include $dir/x\n", nil, "? " + opensslConf + ": an include names a file by a variable, with quotes inside of the name or without its directory"},
		{"a line that goes on", chain + ".include = \\\n/etc/crypto-policies/back-ends/opensslcnf.config", nil, "yes | " + opensslConf + ":7"},
		{"a comment that goes on", chain + "# x \\\n" + line, nil, "no | " + opensslConf + " does not include it"},
		{"a value with a comment that goes on", chain + "x = \"a#b\" \\\r\n" + line, nil, "no | " + opensslConf + " does not include it"},
		{"a comment that ends in two backslashes", chain + "# x \\\\\n" + line, nil, "yes | " + opensslConf + ":8"},
		{"a comment that ends in a backslash and a blank", chain + "# x \\ \n" + line, nil, "yes | " + opensslConf + ":8"},
		{"a mark of a comment in quotes", chain + ".include = \"/etc/x#y.cnf\"\n" + line, map[string]string{"/etc/x#y.cnf": "[b]\nsystem_default = d\n"}, "no | " + opensslConf + ":8 includes it in a section that OpenSSL does not use for TLS"},
		{"quotes inside of the name of a file", chain + line + "\n.include /etc/x\"#y\".cnf\n", nil, "? " + opensslConf + ": an include names a file by a variable, with quotes inside of the name or without its directory"},
		{"a backslash before the mark of a comment", chain + line + "\n[b]\nsystem_default = d\\#x\n", nil, "? " + opensslConf + ": system_default has a variable or quotes inside of the name"},
		{"a second ssl_conf by a number", chain + line + "\n[a]\nssl_conf.2 = nothing\n", nil, "? " + opensslConf + ": the section of openssl_conf has a numbered ssl_conf, such as ssl_conf.2"},
		{"one in a section that is not used", chain + line + "\n[x]\nssl_conf.2 = nothing\n", nil, "yes | " + opensslConf + ":7"},
		{"a file that includes itself", chain + line + "\n.include " + opensslConf + "\n", nil, "? " + opensslConf + " includes too many files"},
		{"empty", "", nil, "no | " + opensslConf + " does not include it"},
		{"missing", "\x00", nil, "no | " + opensslConf + " does not exist"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changes := map[string]string{opensslConf: tt.text}
			maps.Copy(changes, tt.files)
			c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, changes), true)
			if got := said(f, "uses", "openssl", c.Uses); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
	c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, nil).SetError(opensslConf, fs.ErrPermission), true)
	if got := said(f, "uses", "openssl", c.Uses); !strings.HasPrefix(got, "? ") {
		t.Error(got)
	}
	// The name of a file that is included is text of the configuration.
	for _, name := range []string{"/etc/hunter2.cnf", "/etc/hunter2.d"} {
		m := cryptoHost(t, map[string]string{opensslConf: chain + line + "\n.include " + name + "\n", "/etc/hunter2.d/a.cnf": "x = y\n", "/etc/hunter2.cnf": "x = y\n"}).SetError(name, fs.ErrPermission)
		c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, m, true)
		if got := said(f, "uses", "openssl", c.Uses); !strings.HasPrefix(got, "? "+opensslConf+": a file that it includes: ") || strings.Contains(got, "hunter2") {
			t.Error(got)
		}
	}
}

func TestCryptoPolicyLibreswan(t *testing.T) {
	t.Parallel()
	const line = "include /etc/crypto-policies/back-ends/libreswan.config"
	pluto := map[string]string{"/usr/libexec/ipsec/pluto": "x"}
	run := func(changes map[string]string, live bool) string {
		c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, changes), live)
		return said(f, "uses", "libreswan", c.Uses)
	}
	if got := run(pluto, true); got != "yes | /etc/ipsec.conf:37" {
		t.Error(got)
	}
	for text, want := range map[string]string{
		"config setup\n#" + line:                      "no | /etc/ipsec.conf does not include it",
		"config setup\n\t" + line + " # x\n":          "yes | /etc/ipsec.conf:2",
		"include  \"" + line[len("include "):] + "\"": "yes | /etc/ipsec.conf:1",
		"include /etc/ipsec.d/*.conf\n":               "no | /etc/ipsec.conf does not include it",
		"xinclude" + line[len("include"):]:            "no | /etc/ipsec.conf does not include it",
		line + ".bak":                                 "no | /etc/ipsec.conf does not include it",
		"\x00":                                        "no | /etc/ipsec.conf does not exist",
	} {
		pluto[ipsecConf] = text
		if got := run(pluto, true); got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
	if got := run(nil, false); !strings.HasPrefix(got, "? ") {
		t.Errorf("a mounted root whose /usr/sbin is empty: %s", got)
	}
	if got := run(map[string]string{"/usr/sbin/x": "x"}, false); got != "not installed | no program of Libreswan" {
		t.Error(got)
	}
	c, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, map[string]string{"/usr/libexec/ipsec/pluto": "x"}).SetError(ipsecConf, fs.ErrPermission), true)
	if got := said(f, "uses", "libreswan", c.Uses); !strings.HasPrefix(got, "? ") {
		t.Error(got)
	}
}

func TestCryptoPolicyHasNoSecrets(t *testing.T) {
	t.Parallel()
	const planted = "hunter2"
	changes := map[string]string{
		fipsEnabled: planted, "/etc/crypto-policies/config": planted + "/x\n", "/etc/crypto-policies/state/current": planted + " x",
		"/etc/crypto-policies/state/CURRENT.pol": "# Policy " + planted + "\nhash = " + planted + " SHA1\nmin_rsa_size = " + planted + "\n",
		backEnds + "nss.config":                  "password=" + planted, sharedFIPS + "openssh.txt": "Ciphers " + planted + " x\nMACs \"" + planted + "\"/\n",
		backEnds + "openssl.config": "\x00/srv/" + planted, opensslConf: "openssl_conf = $" + planted + "\ninput_password = " + planted + "\n.include = /etc/crypto-policies/back-ends/opensslcnf.config\n",
		ipsecConf: "include " + planted + "\n", "/usr/libexec/ipsec/pluto": "x",
	}
	for _, live := range []bool{true, false} {
		_, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, changes), live)
		if data, err := json.Marshal(f); err != nil || strings.Contains(string(data), planted) {
			t.Errorf("%s %v", data, err)
		}
	}
	// The files that are never read by a name in a configuration.
	changes = map[string]string{"/etc/pki/tls/private/x.cnf": planted, opensslConf: ".include /etc/pki/tls/private/x.cnf\n.include /etc/shadow\n", "/etc/shadow": "root:" + planted}
	_, f := collectOf[CryptoPolicy](t, cryptoPolicyCollector{}, cryptoHost(t, changes), true)
	if data, err := json.Marshal(f); err != nil || strings.Contains(string(data), planted) {
		t.Errorf("%s %v", data, err)
	}
}

func TestRPMFileDigests(t *testing.T) {
	t.Parallel()
	m := cryptoHost(t, nil)
	digests, err := rpmDigests(context.Background(), m, "crypto-policies", "nss")
	if err != nil || len(digests[sharedFIPS+"openssl.txt"]) != 1 || len(digests["/etc/crypto-policies/local.d/nss-p11-kit.config"]) != 1 || len(digests) != 15 {
		t.Errorf("%d checksums, %v", len(digests), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := rpmDigests(ctx, m, "crypto-policies", "nss"); !errors.Is(err, context.Canceled) {
		t.Errorf("out of time: %v", err)
	}
	if _, err := rpmDigests(context.Background(), m, "crypto-policies", "bash"); err == nil || !strings.Contains(err.Error(), "does not have the package bash") {
		t.Error(err)
	}
	pkgs, err := readRPMSQLite([]byte(cryptoFiles(t)[usualRPMDB]))
	if err != nil || len(pkgs) != 2 {
		t.Fatal(pkgs, err)
	}
	// A damaged header is an error or fewer checksums, never a panic, and never another checksum of a file.
	header := pkgs[0].header
	for i := 8; i < len(header) && i < 3000; i += 7 {
		damaged := slices.Clone(header)
		damaged[i] ^= 0xff
		if p, err := parseRPMHeader(damaged); err == nil && p.header != nil {
			_, _ = rpmFileDigests(p.header)
		}
	}
}

// rpmTag is an entry of the index of a header.
type rpmTag struct{ tag, kind, offset, count uint32 }

// craftedHeader is a header of crypto-policies with these entries, whose offsets are those in the data.
func craftedHeader(data string, tags ...rpmTag) []byte {
	const start = "crypto-policies\x001\x001\x00" // 20 bytes: a number is at a multiple of four
	all := []rpmTag{{rpmTagName, rpmTypeString, 0, 1}, {rpmTagVersion, rpmTypeString, 16, 1}, {rpmTagRelease, rpmTypeString, 18, 1}}
	for _, tag := range tags {
		tag.offset += uint32(len(start))
		all = append(all, tag)
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(len(all)))
	b = binary.BigEndian.AppendUint32(b, uint32(len(start)+len(data)))
	for _, tag := range all {
		for _, v := range []uint32{tag.tag, tag.kind, tag.offset, tag.count} {
			b = binary.BigEndian.AppendUint32(b, v)
		}
	}
	return append(append(b, start...), data...)
}

// A small image must not make the scan take the memory of the machine: what is made of a header has a bound, whatever its index says.
func TestRPMFileDigestsOfCraftedHeaders(t *testing.T) {
	// Not parallel: it measures the memory of the whole process.
	const files = 100000
	var repeated []rpmTag
	for range 200 {
		repeated = append(repeated, rpmTag{rpmTagDirIndexes, rpmTypeInt32, 0, 1 << 18})
	}
	sha256 := "\x00\x00\x00\x08"
	dir := "/" + strings.Repeat("d", 4000) + "/\x00"
	// Files that each are in the one long directory.
	long := func(n uint32) []byte {
		data := sha256 + strings.Repeat("\x00\x00\x00\x00", int(n)) + dir + strings.Repeat("a\x00", int(n))
		names := 4 + 4*n + uint32(len(dir))
		return craftedHeader(data, rpmTag{rpmTagFileDigestAlgo, rpmTypeInt32, 0, 1}, rpmTag{rpmTagDirIndexes, rpmTypeInt32, 4, n}, rpmTag{rpmTagDirNames, rpmTypeStrings, 4 + 4*n, 1},
			rpmTag{rpmTagBaseNames, rpmTypeStrings, names, n}, rpmTag{rpmTagFileDigests, rpmTypeStrings, names, n})
	}
	for _, tt := range []struct {
		name   string
		header []byte
		fails  bool
	}{
		{"a tag 200 times", craftedHeader(strings.Repeat("\x00", 1<<20), repeated...), true},
		{"a tag twice", craftedHeader(sha256, rpmTag{rpmTagFileDigestAlgo, rpmTypeInt32, 0, 1}, rpmTag{rpmTagFileDigestAlgo, rpmTypeInt32, 0, 1}), true},
		{"a tag twice, once outside of the header", craftedHeader(sha256, rpmTag{rpmTagFileDigestAlgo, rpmTypeInt32, 0, 1}, rpmTag{rpmTagFileDigestAlgo, rpmTypeInt32, 1 << 30, 1}), true},
		{"too many files", long(files), true},
		{"as many files as there may be, none of them asked for", long(maxRPMFiles), false},
	} {
		p, err := parseRPMHeader(tt.header)
		if err != nil || p.header == nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		digests, err := rpmFileDigests(p.header)
		runtime.ReadMemStats(&after)
		if took := after.TotalAlloc - before.TotalAlloc; took > 4<<20 {
			t.Errorf("%s: %d bytes for a header of %d", tt.name, took, len(tt.header))
		}
		if errors.Is(err, errMalformedDB) != tt.fails || len(digests) != 0 {
			t.Errorf("%s: %d checksums, %v", tt.name, len(digests), err)
		}
	}
}

func FuzzRPMFileDigests(f *testing.F) {
	pkgs, err := readRPMSQLite([]byte(cryptoFiles(f)[usualRPMDB]))
	if err != nil {
		f.Fatal(err)
	}
	for _, p := range pkgs {
		f.Add(p.header)
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		if p, err := parseRPMHeader(data); err == nil && p.header != nil {
			_, _ = rpmFileDigests(p.header)
		}
	})
}

func FuzzOpenSSLConf(f *testing.F) {
	f.Add([]byte("openssl_conf = a\n[a]\nssl_conf=b\n[b]\nsystem_default=c\n[c]\n.include = /etc/crypto-policies/back-ends/opensslcnf.config\n.include /etc/pki/tls/openssl.cnf\n.include /etc\n"))
	fuzzCollector(f, cryptoPolicyCollector{}, opensslConf, "crypto/rocky-9")
}

func FuzzCryptoPolicyDump(f *testing.F) {
	f.Add([]byte("# Policy FIPS dump\nhash = SHA1 \x00\nhash@rpm = SHA1\nmin_rsa_size = 99999999999999999999\n"))
	fuzzCollector(f, cryptoPolicyCollector{}, "/etc/crypto-policies/state/CURRENT.pol", "crypto/rocky-9")
}

func FuzzCryptoPolicySSH(f *testing.F) {
	fuzzCollector(f, cryptoPolicyCollector{}, backEnds+"openssh.config", "crypto/rocky-9")
}
