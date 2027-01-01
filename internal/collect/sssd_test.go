package collect

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const sssdConfig = `[sssd]
services = nss, pam
domains = corp.example
certificate_verification = ocsp_dgst=sha512
[domain/corp.example]
id_provider = ldap
ldap_default_authtok = hunter2
local_auth_policy = enable:smartcard
[pam]
pam_cert_auth = True
[certmap/corp.example/piv]
matchrule = <SAN>.*EDIPI@mil
maprule = (userCertificate;binary={cert!bin})
`

// sssdFiles is Rocky Linux 9 with SSSD, the PAM rules that authselect makes for it, and a configuration for smart cards. A name of a file of SSSD ends with its mode
// in the changes when it is not 0600.
func sssdFiles(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "sssd-rocky-9")
	files["/dev/null"], files["/usr/sbin/sssd"], files[hostfs.SSSDConf] = "", "\x7fELF", sssdConfig
	files["/etc/pam.d/system-auth"] = authselectFile(t, "el9-sssd")
	maps.Copy(files, changes)
	m := hostfs.NewMemFS()
	for name, text := range files {
		target, link := strings.CutPrefix(text, "\x00")
		switch mode := uint32(0o644); {
		case !link:
			if name, ok := strings.CutSuffix(name, ":0644"); ok {
				m.AddFile(name, text, 0o644, 0, 0)
				continue
			}
			if strings.HasPrefix(name, "/etc/sssd/") {
				mode = 0o600
			}
			m.AddFile(name, text, mode, 0, 0)
		case target != "":
			m.AddSymlink(name, target)
		}
	}
	return m
}

func authselectFile(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/authselect/" + name + "/etc/authselect/system-auth")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSSSD(t *testing.T) {
	t.Parallel()
	const (
		conf    = hostfs.SSSDConf
		snippet = hostfs.SSSDConfDir + "/a.conf"
		unit    = "/etc/systemd/system/sssd.service.d/x.conf"
		sss     = "auth        sufficient                                   pam_sss.so forward_pass"
		noCard  = "no no PAM rule of a login on the machine (login and the like) asks SSSD for a card (/etc/sssd/sssd.conf:10) | review | review | no"
		loose   = "? SSSD does not start with /etc/sssd/sssd.conf: its mode is 0644, where it may be for root only (0600)"
		skipped = "SSSD does not use " + snippet + ": its mode is 0644, where it may be for root only (0600)"
		follows = "sssd is started by sssd.service in a way that vmsctl cannot follow, and may read other settings than those of /etc/sssd/sssd.conf ("
	)
	auth := authselectFile(t, "el9-sssd")
	if !strings.Contains(auth, sss) {
		t.Fatal("the rules of authselect have changed")
	}
	yes := "yes /etc/sssd/sssd.conf:10, asked by login at /etc/pam.d/system-auth:10 | yes | yes | no"
	login := func(rules ...string) map[string]string {
		return map[string]string{"/etc/pam.d/login": strings.Join(rules, "\n") + "\n"}
	}
	asked := func(line int) string {
		return strings.Replace(yes, "/etc/pam.d/system-auth:10", fmt.Sprintf("/etc/pam.d/login:%d", line), 1)
	}
	unreached := func(line int) string {
		return fmt.Sprintf("no no login that passes has pam_sss.so of login at /etc/pam.d/login:%d ask for a card: other rules end it, skip that one or ask for a password first (/etc/sssd/sssd.conf:10) | review | review | no", line)
	}
	unknown := func(line int) string {
		return fmt.Sprintf("? whether pam_sss.so of login at /etc/pam.d/login:%d asks for a card depends on modules that vmsctl does not know", line)
	}
	edit := func(old, text string) string { return strings.Replace(sssdConfig, old, text, 1) }
	for _, tt := range []struct {
		name    string
		changes map[string]string
		want    string
	}{
		{"set up", nil, yes},
		{"turned off", map[string]string{conf: edit("True", "False")}, "no pam_cert_auth is false (/etc/sssd/sssd.conf:10) | review | review | no"},
		{"no configuration", map[string]string{conf: "\x00"}, "no there is no /etc/sssd/sssd.conf | review | review | no"},
		{"no check of the certificate", map[string]string{conf: edit("ocsp_dgst=sha512", "no_verification")}, strings.Replace(yes, "| yes |", "| no |", 1)},
		{"the rule of the STIG", map[string]string{conf: edit("<SAN>", "")}, strings.Replace(yes, "| yes | yes |", "| yes | no |", 1)},

		{"PAM does not ask SSSD", map[string]string{"/etc/pam.d/system-auth": strings.Replace(auth, sss, "", 1)}, noCard},
		{"only for the password", map[string]string{"/etc/pam.d/system-auth": strings.Replace(auth, "pam_sss.so forward_pass", "pam_sss.so use_first_pass", 1)}, noCard},
		{"no PAM rules of login", map[string]string{"/etc/pam.d/login": "\x00"}, noCard},
		{"another login asks", map[string]string{"/etc/pam.d/login": "\x00", "/etc/pam.d/gdm-smartcard": "auth required pam_sss.so allow_missing_name\n"}, "yes /etc/sssd/sssd.conf:10, asked by gdm-smartcard at /etc/pam.d/gdm-smartcard:1 | yes | yes | no"},
		{"only su asks", map[string]string{"/etc/pam.d/login": "\x00", "/etc/pam.d/su": "auth required pam_sss.so\n"}, noCard},
		{"login is not one of the services for cards", map[string]string{conf: edit("True", "True\npam_p11_allowed_services = -login")}, noCard},
		{"PAM rules of the smart card feature", login("auth required pam_env.so", "auth [default=2 ignore=ignore success=ok] pam_localuser.so", "auth sufficient pam_unix.so",
			"auth [default=1 ignore=ignore success=ok] pam_usertype.so isregular", "auth [success=done ignore=ignore default=die] pam_sss.so try_cert_auth", "auth required pam_deny.so"), asked(5)},
		{"after a password", login("auth sufficient pam_unix.so nullok try_first_pass", sss, "auth required pam_deny.so"), unreached(2)},
		{"after a password that jumps", login("auth [success=2 default=ignore] pam_unix.so", sss, "auth requisite pam_deny.so", "auth required pam_permit.so"), unreached(2)},
		{"after a password that is not of the files", login("auth [success=done user_unknown=ignore default=die] pam_unix.so", sss), unreached(2)},
		{"after a password that is needed", login("auth required pam_unix.so", sss), unreached(2)},
		{"only after a password that is right", login("auth requisite pam_unix.so", sss), unreached(2)},
		{"only with a card, after a password", login("auth optional pam_unix.so", "auth sufficient pam_sss.so try_cert_auth"), unreached(2)},
		{"asks again after a password", login("auth sufficient pam_unix.so", "auth sufficient pam_sss.so prompt_always"), asked(2)},
		{"takes the first password, and asks always", login("auth sufficient pam_unix.so", "auth sufficient pam_sss.so prompt_always use_first_pass"), noCard},
		{"after a module that only takes a password", login("auth sufficient pam_unix.so use_first_pass", sss), unknown(2)},
		{"after a password of another directory", login("auth sufficient pam_winbind.so", sss), unknown(2)},
		{"after the card or the password of another domain", login("auth sufficient pam_sss.so domains=other forward_pass", sss), unknown(2)},
		{"after a module that is not known", login("auth optional pam_hunter.so", "auth required pam_hunter.so", sss), unknown(3)},
		{"after a module that is not known, and asks again", login("auth optional pam_hunter.so", "auth sufficient pam_sss.so prompt_always"), asked(2)},
		{"after modules that ask nothing", login("auth optional pam_fprintd.so", "auth sufficient pam_u2f.so cue", "auth required pam_faillock.so preauth", "auth optional pam_selinux_permit.so", sss), asked(5)},
		{"after checks of the user", login("auth required pam_shells.so", "auth required pam_wheel.so", "auth required pam_tally2.so", "auth optional pam_exec.so /x", sss), asked(5)},
		{"after a command that gets the password", login("auth optional pam_exec.so expose_authtok /x", sss), unknown(2)},
		{"a module that is not known, which must jump to it", login("auth [success=1 default=ignore] pam_hunter.so", "auth requisite pam_deny.so", sss), unknown(3)},
		{"behind a module that refuses all", login("auth requisite pam_deny.so", sss), unreached(2)},
		{"and with one that lets the stack go on", login("auth required pam_deny.so", sss), unreached(2)},
		{"behind the password alone", login("auth [success=done default=die] pam_unix.so", sss), unreached(2)},
		{"behind one that lets all in", login("auth sufficient pam_permit.so", sss), unreached(2)},
		{"jumped over", login("auth [default=1] pam_permit.so", sss, "auth required pam_unix.so"), unreached(2)},
		{"only for another domain", login("auth sufficient pam_sss.so domains=corp.example domains=other"), noCard},
		{"only for some domains", login("auth sufficient pam_sss.so domains=other,CORP.example"), asked(1)},
		{"only for no domain", login("auth sufficient pam_sss.so domains="), noCard},
		{"only passwords for a directory", map[string]string{conf: edit("enable:smartcard", "match")}, "no no domain in use takes cards: with the provider ldap or proxy it needs local_auth_policy = enable:smartcard, or Kerberos (/etc/sssd/sssd.conf:8) | review | review | no"},
		{"a rule that is not one, for two logins", map[string]string{"/etc/pam.d/system-auth": "auth requisit pam_deny.so\n" + auth, "/etc/pam.d/gdm-password": "auth include system-auth\n"}, "? /etc/pam.d/system-auth:1"},
		{"a directory that only some versions of PAM read", map[string]string{"/etc/pam.d/login": "\x00", "/usr/lib/pam.d/login": "auth include system-auth\n"}, "? libpam.so.0 not found, so whether it reads /usr/lib/pam.d is unknown"},
		{"PAM rules that are not there", map[string]string{"/etc/pam.d/system-auth": "\x00"}, "? /etc/pam.d/system-auth"},

		{"a setting that is not followed", map[string]string{conf: edit("True", "True\npam_app_services = hunter2")}, "? vmsctl does not follow pam_app_services (/etc/sssd/sssd.conf:11)"},
		{"a setting that is not followed, and no card", map[string]string{conf: edit("True", "False\npam_app_services = hunter2")}, "no pam_cert_auth is false (/etc/sssd/sssd.conf:10) | review | review | no"},
		{"without the service for PAM", map[string]string{conf: edit("nss, pam", "nss")}, "no the list of services in [sssd] does not have pam (/etc/sssd/sssd.conf:2) | review | review | no"},
		{"its socket instead", map[string]string{conf: edit("nss, pam", "nss"), "/etc/systemd/system/sssd.service.wants/sssd-pam.socket": "\x00/usr/lib/systemd/system/sssd-pam.socket"}, "? systemd may start the part of SSSD for PAM (sssd-pam.socket), which vmsctl does not follow"},

		{"another configuration", map[string]string{unit: "[Service]\nExecStart=\nExecStart=/usr/sbin/sssd -i -c /etc/hunter2\n"}, "? " + follows + unit + ":3)"},
		{"options of the log", map[string]string{"/etc/sysconfig/sssd": "DEBUG_LOGGER=--logger=journald\n"}, yes},
		{"another account", map[string]string{unit: "[Service]\nUser=sssd\n"}, "? sssd.service does not run as root, and SSSD then takes files that are for its own account"},

		{"a file that others may read", map[string]string{conf: "\x00", conf + ":0644": sssdConfig}, loose},
		{"a file of conf.d that others may read", map[string]string{snippet + ":0644": "[domain/corp.example]\ncache_credentials = true\n"}, strings.Replace(yes, "| no", "| ? "+skipped, 1)},
		{"a file of conf.d that others may read, and no card", map[string]string{conf: edit("True", "False"), snippet + ":0644": "[pam]\npam_cert_auth = True\n"}, "no pam_cert_auth is false; " + skipped + " (/etc/sssd/sssd.conf:10) | review | review | ? " + skipped},
		{"cached logins", map[string]string{snippet: "[domain/corp.example]\ncache_credentials = true\n[pam]\noffline_credentials_expiration = 1\n"}, strings.Replace(yes, "| no", "| yes 1", 1)},
		{"cached logins with an odd number of days", map[string]string{snippet: "[domain/corp.example]\ncache_credentials = true\n[pam]\noffline_credentials_expiration = 01\n"}, strings.Replace(yes, "| no", "| yes invalid: not a plain number", 1)},
		{"cached logins with no number of days", map[string]string{snippet: "[domain/corp.example]\ncache_credentials = true\n[pam]\noffline_credentials_expiration = hunter2\n"}, "no offline_credentials_expiration is no number, and the part of SSSD for PAM does not start with it (/etc/sssd/conf.d/a.conf:4) | review | review | yes invalid: not a plain number"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, f := collectOf[SSSD](t, sssdCollector{}, sssdFiles(t, tt.changes), false)
			noHunter2(t, f)
			var got []string
			for _, key := range []string{"cert_login", "cert_status", "cert_mapping", "cached_logins"} {
				one := said(f, "settings", key, s.Settings)
				if value, source, _ := strings.Cut(one, " | "); key == "cert_login" && !strings.HasPrefix(one, "?") {
					one = value + " " + source
				} else {
					one = value
				}
				if key == "cached_logins" && one == "yes" {
					one += " " + s.Settings["offline_credentials_expiration"].Value
				}
				got = append(got, one)
			}
			line := strings.Join(got, " | ")
			if why, ok := strings.CutPrefix(tt.want, "? "); ok {
				if !strings.HasPrefix(got[0], "? ") || !strings.Contains(got[0], why) || got[1] != got[0] || got[2] != got[0] {
					t.Errorf("got  %s\nwant %s", line, tt.want)
				}
				return
			}
			if line != tt.want || !s.Present || !f.Complete {
				t.Errorf("got  %s\nwant %s", line, tt.want)
			}
		})
	}

	// What authselect makes with its features.
	for name, line := range map[string]int{"el9-sssd-all": 11, "el9-sssd-stig": 11} {
		s, f := collectOf[SSSD](t, sssdCollector{}, sssdFiles(t, map[string]string{"/etc/pam.d/system-auth": authselectFile(t, name)}), false)
		want := fmt.Sprintf("/etc/sssd/sssd.conf:10, asked by login at /etc/pam.d/system-auth:%d", line)
		if login := s.Settings["cert_login"]; login.Value != "yes" || login.Source != want {
			t.Errorf("%s: %+v %q, want yes %s", name, login, f.Skipped, want)
		}
	}

	if s, f := collectOf[SSSD](t, sssdCollector{}, sssdFiles(t, map[string]string{"/usr/sbin/sssd": "\x00"}), false); s.Present || !f.Complete || len(s.Settings) != 0 {
		t.Errorf("no SSSD: %+v %+v", s, f)
	}
	for _, name := range []string{conf, snippet, hostfs.SSSDConfDir} {
		m := sssdFiles(t, map[string]string{snippet: ""}).SetError(name, fs.ErrPermission)
		if _, err := (sssdCollector{}).Collect(t.Context(), hostfs.NewTestHost(m, nil, false)); err == nil {
			t.Errorf("%s cannot be read, and the collector has an answer", name)
		}
	}
}

func TestOpenSC(t *testing.T) {
	t.Parallel()
	const (
		none   = " no line of /etc/opensc.conf sets card_drivers in app default"
		app    = "app default {\n"
		driver = "\tcard_drivers = cac;\n"
	)
	yes := func(line int) string { return fmt.Sprintf("cac /etc/opensc.conf:%d", line) }
	other := func(line int) string { return fmt.Sprintf("other /etc/opensc.conf:%d", line) }
	refused := func(line int) string {
		return fmt.Sprintf(" OpenSC uses nothing of /etc/opensc.conf, as it does not take line %d", line)
	}
	stock := loadTree(t, "sssd-rocky-9")[openscConf]
	// The answer of opensc-tool 0.23.0 for each of these was compared.
	for _, tt := range []struct{ name, conf, want string }{
		{"stock", stock, none},
		{"set with opensc-tool", strings.Replace(stock, "enable_pinpad = false;\n\t}\n", "enable_pinpad = false;\n\t}\n"+driver, 1), yes(12)},
		{"no file", "\x00", none},
		{"empty", "", none},
		{"plain", app + driver + "}\n", yes(2)},
		{"in one line, in capitals and quotes", `APP "default" {CARD_DRIVERS = "cac" ;}`, yes(1)},
		{"another letter that is an s in capitals", app + "card_driver\u017f = cac;\n}\n", none},
		{"more drivers after it", app + "card_drivers = cac, hunter2;\n}\n", yes(2)},
		{"more drivers before it", app + "card_drivers = hunter2, cac;\n}\n", other(2)},
		{"one word", app + "card_drivers = \"cac, hunter2\";\n}\n", other(2)},
		{"in capitals", app + "card_drivers = CAC;\n}\n", other(2)},
		{"on the next line", app + "card_drivers =\ncac;\n}\n", yes(3)},
		{"a comment", app + "#" + driver + "}\n", none},
		{"a comment after it", app + "card_drivers = cac; # hunter2\n}\n", yes(2)},
		{"a comment before the value", app + "card_drivers = # hunter2\ncac;\n}\n", refused(3)},
		{"without a semicolon", app + "card_drivers = cac\n}\n", yes(2)},
		{"without the last brace", app + driver, yes(2)},
		{"a brace too many", app + driver + "}\n}\n", refused(4)},
		{"twice in the block", app + "card_drivers = hunter2;\n" + driver + "}\n", other(2)},
		{"a second block", app + "}\n" + app + driver + "}\n", none},
		{"another app", "app opensc-pkcs11 {\n" + driver + "}\n", none},
		{"outside", driver + app + "}\n", none},
		{"in a block of the app", app + "x {\n" + driver + "}\n}\n", none},
		{"an empty list", app + "card_drivers = ;\n}\n", none},
		{"a quote without an end", app + "card_drivers = \"cac\n;\n}\n", other(2)},
		{"a quote at the end of the file", app + "card_drivers = \"cac", other(2)},
		{"too deep", strings.Repeat("x {\n", 17), refused(17)},
		{"no key", app + "= hunter2;\n}\n", refused(2)},
		{"a zero byte", app + driver + "}\n\x00", "? /etc/opensc.conf has a zero byte"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o, f := collectOf[OpenSC](t, openscCollector{}, openscHost(tt.conf), false)
			noHunter2(t, f)
			got := o.Settings["card_driver"].Value + " " + o.Settings["card_driver"].Source
			if len(f.Unknown) > 0 {
				got = "? " + strings.Join(f.Skipped, "; ")
			}
			if got != tt.want || !o.Present {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
	if o, f := collectOf[OpenSC](t, openscCollector{}, hostfs.NewMemFS().AddFile(openscConf, app+driver+"}\n", 0o644, 0, 0), false); o.Present || len(o.Settings) != 0 || !f.Complete {
		t.Errorf("no OpenSC: %+v %+v", o, f)
	}
	if _, err := (openscCollector{}).Collect(t.Context(), hostfs.NewTestHost(openscHost("").SetError(openscConf, fs.ErrPermission), nil, false)); err == nil {
		t.Errorf("%s cannot be read, and the collector has an answer", openscConf)
	}
}

// A file with many keys was read in a time that grows with the square of their number.
func TestOpenSCManyKeys(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString("app default {\n")
	for i := range 300_000 {
		fmt.Fprintf(&b, "k%d=v;\n", i)
	}
	b.WriteString("card_drivers = cac;\n}\n")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	done := make(chan string, 1)
	go func() {
		o, _ := collectOf[OpenSC](t, openscCollector{}, openscHost(b.String()), false)
		done <- o.Settings["card_driver"].Value
	}()
	select {
	case got := <-done:
		if got != "cac" {
			t.Errorf("got %q", got)
		}
	case <-ctx.Done():
		t.Fatal("it takes too long")
	}
}

func openscHost(conf string) *hostfs.MemFS {
	m := hostfs.NewMemFS().AddFile("/usr/bin/opensc-tool", "\x7fELF", 0o755, 0, 0)
	if conf != "\x00" {
		m.AddFile(openscConf, conf, 0o644, 0, 0)
	}
	return m
}

func FuzzOpenSC(f *testing.F) {
	f.Add("app default {\n\tcard_drivers = cac;\n}\n")
	f.Add("a \"b\" , c = { # x\n}")
	f.Fuzz(func(t *testing.T, conf string) {
		o, _ := collectOf[OpenSC](t, openscCollector{}, openscHost(conf), false)
		if v := o.Settings["card_driver"].Value; v != "" && v != "cac" && v != "other" {
			t.Errorf("a text of the file is in the facts: %q", v)
		}
	})
}
