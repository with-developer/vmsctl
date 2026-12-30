package collect

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The values are those that libuser 0.63 of Rocky Linux 9 has for defaults/crypt_style with these files.
func TestLibuser(t *testing.T) {
	t.Parallel()
	const line, none = "[defaults]\ncrypt_style = sha512\n", " | no line of [defaults] in /etc/libuser.conf sets crypt_style"
	for name, tt := range map[string]struct{ text, want string }{
		"as installed":              {loadTree(t, "umask-rocky-9")[libuserConf], "sha512 | /etc/libuser.conf:20"},
		"set":                       {line, "sha512 | /etc/libuser.conf:2"},
		"without blanks":            {"[defaults]\ncrypt_style=sha512", "sha512 | /etc/libuser.conf:2"},
		"with more blanks and CRLF": {" [defaults]\r\n\tcrypt_style \t=  sha512 \r\n", "sha512 | /etc/libuser.conf:2"},
		"other letters":             {"[DEFAULTS]\nCrypt_Style = SHA512\n", "SHA512 | /etc/libuser.conf:2"},
		"the first line counts":     {"[defaults]\ncrypt_style = md5\ncrypt_style = sha512\n", "md5 | /etc/libuser.conf:2"},
		"the section again":         {"[defaults]\nx = 1\n[import]\ncrypt_style = des\n[defaults]\ncrypt_style = sha256\n", "sha256 | /etc/libuser.conf:6"},
		"a comment":                 {"[defaults]\n# crypt_style = sha512\n", none},
		"another section":           {"[import]\ncrypt_style = sha512\n", none},
		"before a section":          {"crypt_style = sha512\n[defaults]\n", none},
		"a section without its end": {"[defaults\ncrypt_style = sha512\n", none},
		"no value":                  {"[defaults]\ncrypt_style =\n", " | /etc/libuser.conf:2"},
		"no equals sign":            {"[defaults]\ncrypt_style sha512\n", none},
		"after a NUL":               {"[defaults]\n\x00\n" + line, none},
		"a comment after the value": {"[defaults]\ncrypt_style = sha512 # x\n", facts.Invalid("a value that is no known method, and is not shown") + " | /etc/libuser.conf:2"},
		"a quoted value":            {"[defaults]\ncrypt_style = \"sha512\"\n", facts.Invalid("a value that is no known method, and is not shown") + " | /etc/libuser.conf:2"},
		"another method":            {"[defaults]\ncrypt_style = blowfish\n", "blowfish | /etc/libuser.conf:2"},
		"a word that is none":       {"[defaults]\ncrypt_style = S3cretPw\n", facts.Invalid("a value that is no known method, and is not shown") + " | /etc/libuser.conf:2"},
		"empty":                     {"", none},
	} {
		l, f := collectOf[Libuser](t, libuserCollector{}, hostfs.NewMemFS().AddFile(libuserConf, tt.text, 0o644, 0, 0), false)
		if got := said(f, "settings", "crypt_style", l.Settings); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
	l, f := collectOf[Libuser](t, libuserCollector{}, hostfs.NewMemFS().AddDir("/etc", 0o755, 0, 0), false)
	if got := said(f, "settings", "crypt_style", l.Settings); got != " | /etc/libuser.conf is not there" {
		t.Error(got)
	}
	if _, err := collect(t, libuserCollector{}, hostfs.NewMemFS().AddFile(libuserConf, line, 0o600, 0, 0).SetError(libuserConf, fs.ErrPermission)); err == nil {
		t.Error("no error for a file that cannot be read")
	}
}

// The file can have the password of a directory server.
func TestLibuserTellsNoSecret(t *testing.T) {
	t.Parallel()
	for _, style := range []string{"PLANTED/1 x", "PLANTED", "S3cretPLANTED"} {
		text := "[defaults]\ncrypt_style = " + style + "\n[ldap]\nbinddn = cn=PLANTED\npassword = PLANTED\n[sasl]\nPLANTED\n[PLANTED]\n"
		f, err := collect(t, libuserCollector{}, hostfs.NewMemFS().AddFile(libuserConf, text, 0o600, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		if data, err := json.Marshal(f); err != nil || strings.Contains(string(data), "PLANTED") {
			t.Errorf("%s, %v", data, err)
		}
	}
}

func FuzzLibuserConf(f *testing.F) {
	f.Add([]byte("[defaults\n[DEFAULTS]x\ncrypt_style==\x00"))
	fuzzCollector(f, libuserCollector{}, libuserConf, "umask-rocky-9")
}
