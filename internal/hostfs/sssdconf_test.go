package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

const sssdGood = `[sssd]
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

// said is what the configuration says, in one line: the answers about logins with a certificate, its status, its mapping, and cached logins with their days.
func (c *SSSDConfig) said() string {
	if c.Problem != "" {
		return "? " + c.Problem
	}
	var out []string
	for _, a := range []SSSDAnswer{c.CertLogin, c.CertStatus, c.CertMap, c.CachedLogins} {
		out = append(out, a.Answer)
	}
	return strings.Join(append(out, c.OfflineDays), " ")
}

func sssdOf(t testing.TB, files map[string]string) *SSSDConfig {
	t.Helper()
	m := NewMemFS()
	for name, text := range files {
		m.AddFile(name, text, 0o600, 0, 0)
	}
	c, err := ReadSSSDConfig(m)
	if err != nil {
		t.Fatal(err)
	}
	if all := fmt.Sprintf("%+v", c); strings.Contains(all, "hunter2") {
		t.Errorf("a text of the file is in the answers: %s", all)
	}
	return c
}

// How SSSD 2.9.9 of Rocky Linux 9 reads each of these was tried with the program.
func TestSSSDSyntax(t *testing.T) {
	t.Parallel()
	const (
		on  = "yes review review no 0"
		off = "no review review no 0"
	)
	base := "[sssd]\nservices = pam\ndomains = a\n[domain/a]\nid_provider = ad\n"
	refused := func(what string) string { return "? SSSD does not start with /etc/sssd/sssd.conf: " + what }
	noSetting, noEnd := "is neither a section nor a setting (key = value)", "has a section without a ] at its end"
	for _, tt := range []struct{ name, text, want string }{
		{"plain", base + "[pam]\npam_cert_auth = True\n", on},
		{"without blanks and with others", base + "[ PAM ]  \n \t Pam_Cert_Auth\t=\tTRUE  \r\n", on},
		{"a comment that is commented out", base + "[pam]\n#pam_cert_auth = True\n;pam_cert_auth = True\n//pam_cert_auth = True\n", off},
		{"a comment after blanks is a key", base + "[pam]\n  #pam_cert_auth = True\n", off},
		{"a comment after the value", base + "[pam]\npam_cert_auth = True # hunter2\n", off},
		{"quotes", base + "[pam]\npam_cert_auth = \"True\"\n", off},
		{"yes", base + "[pam]\npam_cert_auth = yes\n", off},
		{"the last one counts", base + "[pam]\npam_cert_auth = True\n[nss]\n[pam]\npam_cert_auth = false\n", off},
		{"an empty one counts too", base + "[pam]\npam_cert_auth = True\npam_cert_auth =\n", off},
		{"another section", base + "pam_cert_auth = True\n", off},
		{"before any section", "pam_cert_auth = True\n" + base, off},
		{"a mark of UTF-8", "\xef\xbb\xbf" + base + "[pam]\npam_cert_auth = True\n", on},
		{"no line end", base + "[pam]\npam_cert_auth = True", on},
		{"a comment over lines", base + "[pam]\n/* x\npam_cert_auth = True\n */\n", off},
		{"the end of a comment without anything before it, which libini_config does not see", base + "[pam]\n/* hunter2\n*/\n", refused("a comment that begins with /* does not end")},
		{"a comment over lines that ends later", base + "[pam]\n/* x */ y\npam_cert_auth = True\nz */\n", off},
		{"a comment over one line", base + "[pam]\n/* x */\npam_cert_auth = True\n", on},
		{"a comment without an end", base + "[pam]\npam_cert_auth = True\n/* hunter2\n", refused("a comment that begins with /* does not end")},
		{"no =", base + "[pam]\npam_cert_auth = True\nhunter2\n", refused("line 8 " + noSetting)},
		{"no key", base + "= hunter2\n", refused("line 6 " + noSetting)},
		{"a section with a comment", base + "[pam] # hunter2\n", refused("line 6 " + noEnd)},
		{"a section after a blank", base + " [pam]\n", refused("line 6 " + noSetting)},
		{"a section without a name", base + "[ ]\n", refused("line 6 has a section without a name")},
		{"only a bracket", base + "[\n", refused("line 6 " + noEnd)},
		{"a form feed", base + "\fhunter2 = x\n", refused("line 6 begins with a character that is not allowed there")},
		{"empty", "", refused("it is empty")},
		{"no text", base + "hunter2 = \xff\n", "? /etc/sssd/sssd.conf has bytes that are not text in UTF-8"},
		{"a zero byte", base + "hunter2 = \x00\n", "? /etc/sssd/sssd.conf has bytes that are not text in UTF-8"},
		{"a section with a comma", base + "[domain/a,hunter2]\n", "? /etc/sssd/sssd.conf:6: the name of the section is written in a way that vmsctl does not follow"},
		{"a section that ends in a slash", base + "[hunter2/]\n", "? /etc/sssd/sssd.conf:6: the name of the section is written in a way that vmsctl does not follow"},
		{"a key of the database", base + "dn = hunter2\n", "? /etc/sssd/sssd.conf:6: the name of the setting is written in a way that vmsctl does not follow"},
		{"a long value of a key that is not needed", base + "[pam]\npam_cert_auth = True\nx = " + strings.Repeat("a", 5000) + "\n", on},
		{"a long value", base + "[certmap/a/b]\nmatchrule = <SAN>" + strings.Repeat("(a|", 2000) + "\n", "? /etc/sssd/sssd.conf:7: the value is longer than vmsctl reads (4096 bytes)"},
		{"only comments", "# hunter2\n", "no review review no 0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := sssdOf(t, map[string]string{SSSDConf: tt.text}).said(); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestSSSDAnswers(t *testing.T) {
	t.Parallel()
	with := func(old, text string) string {
		if !strings.Contains(sssdGood, old) {
			t.Fatalf("%q is not in the file", old)
		}
		return strings.Replace(sssdGood, old, text, 1)
	}
	section := func(name, lines string) string { return sssdGood + "[" + name + "]\n" + lines }
	const (
		services = "services = nss, pam\n"
		domains  = "domains = corp.example\n"
		status   = "ocsp_dgst=sha512"
		match    = "matchrule = <SAN>.*EDIPI@mil\n"
		mapping  = "maprule = (userCertificate;binary={cert!bin})\n"
		pam      = "pam_cert_auth = True\n"
		provider = "id_provider = ldap\n"
		policy   = "local_auth_policy = enable:smartcard\n"
	)
	for _, tt := range []struct{ name, text, want string }{
		{"all set", sssdGood, "yes yes yes no 0"},

		{"no pam in the services", with(services, "services = nss\n"), "no yes yes no 0"},
		{"no services", with(services, ""), "no yes yes no 0"},
		{"services in capitals", with(services, "services = NSS ,pam,\n"), "yes yes yes no 0"},
		{"PAM in capitals, for which SSSD finds no program", with(services, "services = nss, PAM\n"), "no yes yes no 0"},
		{"proxy", with(provider, "id_provider = proxy\nproxy_lib_name = files\nproxy_pam_target = x\n"), "yes yes review no 0"},
		{"proxy without its library", with(provider, "id_provider = proxy\n"), "no yes review no 0"},
		{"passwords by a proxy without its service", strings.Replace(with(policy, "auth_provider = proxy\n"), provider, "id_provider = files\n", 1), "no yes review no 0"},
		{"passwords by a proxy with its service", strings.Replace(with(policy, "auth_provider = proxy\nproxy_pam_target = x\n"), provider, "id_provider = files\n", 1), "yes yes review no 0"},
		{"access by a proxy without its service", strings.Replace(with(policy, "access_provider = proxy\n"), provider, "id_provider = files\n", 1), "no yes review no 0"},
		{"proxy for cards only", with("id_provider = ldap\n", "id_provider = proxy\nproxy_lib_name = files\nauth_provider = none\n"), "yes yes review no 0"},
		{"proxy for cards only, without a word about the rest", with(provider, "id_provider = proxy\nproxy_lib_name = files\n"), "yes yes review no 0"},
		{"proxy for passwords", with(provider+"ldap_default_authtok = hunter2\n"+policy, "id_provider = proxy\nproxy_lib_name = files\nproxy_pam_target = x\n"), "no yes review no 0"},
		{"proxy for passwords without the service", with(provider+"ldap_default_authtok = hunter2\n"+policy, "id_provider = proxy\nproxy_lib_name = files\n"), "no yes review no 0"},

		{"a directory, which takes only passwords", with(policy, ""), "no yes review no 0"},
		{"what the server takes", with(policy, "local_auth_policy = match\n"), "no yes review no 0"},
		{"only cards", with(policy, "local_auth_policy = Only\n"), "yes yes yes no 0"},
		{"keys and cards", with(policy, "local_auth_policy = enable:passkey, enable:smartcard\n"), "yes yes yes no 0"},
		{"only keys", with(policy, "local_auth_policy = enable:passkey\n"), "no yes review no 0"},
		{"without enable", with(policy, "local_auth_policy = smartcard\n"), "no yes review no 0"},
		{"the last one counts", with(policy, "local_auth_policy = enable:smartcard, disable:smartcard\n"), "no yes review no 0"},
		{"a directory and Kerberos", with(policy, "auth_provider = krb5\n"), "yes yes yes no 0"},
		{"Active Directory", strings.Replace(with(policy, ""), provider, "id_provider = ad\n", 1), "yes yes yes no 0"},
		{"Active Directory, with passwords in a directory", strings.Replace(with(policy, "auth_provider = ldap\n"), provider, "id_provider = ad\n", 1), "no yes review no 0"},
		{"the files", strings.Replace(with(policy, ""), provider, "id_provider = files\n", 1), "yes yes review no 0"},
		{"an unknown way to check passwords", with(policy, policy+"auth_provider = hunter2\n"), "no yes review no 0"},
		{"one of two domains takes cards", with(domains, "domains = corp.example, b\n") + "[domain/b]\nid_provider = ldap\n", "yes yes yes no 0"},
		{"the rule is for the other domain", strings.Replace(with(domains, "domains = corp.example, b\n"), "certmap/corp.example", "certmap/b", 1) + "[domain/b]\nid_provider = ldap\n", "yes yes review no 0"},

		{"pam twice", with(services, "services = nss,pam,pam\n"), "no yes yes no 0"},
		{"nss twice", with(services, "services = nss, nss ,pam\n"), "yes yes yes no 0"},
		{"services for applications", with(pam, pam+"pam_app_services = hunter2\n"), "review yes yes no 0"},
		{"a domain for applications", with(provider, provider+"domain_type = Application\n"), "review yes review no 0"},
		{"a domain for applications beside one for accounts", with(domains, "domains = a, corp.example, b\n") + "[domain/a]\nid_provider = ldap\ndomain_type = application\nlocal_auth_policy = only\n[domain/b]\nid_provider = ldap\n", "yes yes yes no 0"},
		{"the rule is for the one for applications", strings.Replace(with(domains, "domains = corp.example, b\n"), provider, provider+"domain_type = application\n", 1) + "[domain/b]\nid_provider = ldap\nlocal_auth_policy = only\n", "yes yes review no 0"},
		{"a domain for accounts", with(provider, provider+"domain_type = POSIX\n"), "yes yes yes no 0"},
		{"more time for the card", with(pam, pam+"p11_child_timeout = 60\n"), "yes yes yes no 0"},
		{"no time for the card", with(pam, pam+"p11_child_timeout = 0\n"), "review yes yes no 0"},
		{"a time that is no number", with(pam, pam+"p11_child_timeout = hunter2\n"), "review yes yes no 0"},
		{"a time that is too long", with(pam, pam+"p11_child_timeout = 2147483648\n"), "review yes yes no 0"},

		{"an unknown service", with(services, "services = nss, pam, hunter2\n"), "no yes yes no 0"},
		{"no domains", with(domains, ""), "no yes review no 0"},
		{"a domain that is not there", with(domains, "domains = other\n"), "no yes review no 0"},
		{"one of them is not there", with(domains, "domains = other, CORP.example\n"), "yes yes yes no 0"},
		{"a domain twice", with(domains, "domains = corp.example, Corp.Example\n"), "no yes review no 0"},
		{"turned on in its section", strings.Replace(with(domains, ""), provider, provider+"enabled = true\n", 1), "yes yes yes no 0"},
		{"turned off in its section", with(provider, provider+"enabled = False\n"), "no yes review no 0"},
		{"enabled is neither", with(provider, provider+"enabled = 1\n"), "no yes review no 0"},
		{"no provider", with(provider, ""), "no yes review no 0"},
		{"one of two domains without a provider", with(domains, "domains = corp.example, b\n") + "[domain/b]\nenabled = true\n", "yes yes yes no 0"},
		{"one of two domains with an unknown provider", with(domains, "domains = corp.example, b\n") + "[domain/b]\nid_provider = Files\n", "no yes review no 0"},
		{"an unknown provider", with(provider, "id_provider = hunter2\n"), "no yes review no 0"},
		{"another version of the file", with(services, services+"config_file_version = 1\n"), "no yes review no 0"},
		{"an empty version of the file", with(services, services+"config_file_version =\n"), "no yes review no 0"},
		{"this version of the file", with(services, services+"config_file_version = 2\n"), "yes yes yes no 0"},
		{"an unknown user", with(services, services+"user = hunter2\n"), "no yes review no 0"},

		{"no check", with(status, "no_verification"), "yes no yes no 0"},
		{"no check, in capitals", with(status, status+", NO_VERIFICATION"), "yes no yes no 0"},
		{"no OCSP", with(status, status+",no_ocsp"), "yes no yes no 0"},
		{"no OCSP, but a list", with(status, status+",no_ocsp,crl_file=/etc/crl.pem"), "yes review yes no 0"},
		{"OCSP that may fail", with(status, status+",soft_ocsp"), "yes review yes no 0"},
		{"a part of the chain", with(status, status+",partial_chain"), "yes review yes no 0"},
		{"an unknown option", with(status, status+",hunter2"), "yes review yes no 0"},
		{"a weaker digest", with(status, "ocsp_dgst=sha1"), "yes review yes no 0"},
		{"the last digest counts", with(status, "ocsp_dgst=sha512,ocsp_dgst=sha256"), "yes review yes no 0"},
		{"the last digest is right", with(status, "ocsp_dgst=sha256 , OCSP_DGST=sha512"), "yes yes yes no 0"},
		{"blanks around =", with(status, "ocsp_dgst = sha512"), "yes review yes no 0"},
		{"the digest in capitals", with(status, "ocsp_dgst=SHA512"), "yes review yes no 0"},
		{"a responder and a list too", with(status, "ocsp_default_responder=http://ocsp.example,ocsp_default_responder_signing_cert=/etc/x.pem,crl_file=/etc/crl.pem,"+status), "yes yes yes no 0"},
		{"not set", with("certificate_verification", "#certificate_verification"), "yes review yes no 0"},
		{"[pam] has its own", with(pam, pam+"pam_cert_verification = no_verification\n"), "yes no yes no 0"},
		{"[pam] has a weaker one", with(pam, pam+"pam_cert_verification = soft_ocsp\n"), "yes review yes no 0"},
		{"[pam] has the same", with(pam, pam+"pam_cert_verification = "+status+"\n"), "yes yes yes no 0"},
		{"only [pam] has it", strings.Replace(with(status, "no_ocsp"), pam, pam+"pam_cert_verification = "+status+"\n", 1), "yes review yes no 0"},

		{"no mapping", with("[certmap/corp.example/piv]", "[other]"), "yes yes review no 0"},
		{"the rule of the STIG, which SSSD refuses", with(match, "matchrule = .*EDIPI@mil\n"), "yes yes no no 0"},
		{"a refused rule and a good one", section("certmap/corp.example/old", "matchrule = .*EDIPI@mil\n"), "yes yes yes no 0"},
		{"a mapping for another domain", with("certmap/corp.example", "certmap/other"), "yes yes review no 0"},
		{"a mapping without a rule", with("certmap/corp.example/piv", "certmap/corp.example"), "yes yes review no 0"},
		{"IPA", with(provider, "id_provider = ipa\n"), "yes yes review no 0"},
		{"its own domain", with(match, match+"domains = corp.example\n"), "yes yes yes no 0"},
		{"more domains, which SSSD takes for one name", with(match, match+"domains = corp.example, other\n"), "yes yes review no 0"},
		{"a priority", with(match, match+"priority = 10\n"), "yes yes yes no 0"},
		{"a priority that is too large", with(match, match+"priority = 4294967296\n"), "yes yes review no 0"},
		{"one that is too large in another rule", section("certmap/other/x", "priority = 4294967296\n"), "yes yes review no 0"},
		{"no matchrule", with(match, ""), "yes yes yes no 0"},
		{"no maprule", with(mapping, ""), "yes yes review no 0"},
		{"several parts", with(match, "matchrule = KRB5:&&<ISSUER>^CN=DoD,O=Gov$<KU>digitalSignature<EKU>clientAuth,msScLogin<SAN:ntPrincipalName>.*@mil\n"), "yes yes yes no 0"},
		{"an unknown part", with(match, "matchrule = <HUNTER2>x\n"), "yes yes review no 0"},
		{"an unknown use", with(match, "matchrule = <KU>hunter2\n"), "yes yes review no 0"},
		{"no regular expression", with(match, "matchrule = <SUBJECT>(x\n"), "yes yes review no 0"},
		{"a regular expression that only glibc refuses", with(match, "matchrule = <SUBJECT>^*\n"), "yes yes review no 0"},
		{"another one", with(match, "matchrule = <SUBJECT>x$*\n"), "yes yes review no 0"},
		{"a rule of another kind", with(match, "matchrule = HUNTER2:<SUBJECT>x\n"), "yes yes review no 0"},
		{"two comparisons", with(mapping, "maprule = LDAP:(|(mail={subject_rfc822_name})(altSecurityIdentities=X509:<I>{issuer_dn!ad_x500}<S>{subject_dn!ad_x500}))\n"), "yes yes yes no 0"},
		{"a maprule without the certificate", with(mapping, "maprule = (uid=hunter2)\n"), "yes yes review no 0"},
		{"a maprule that is not finished", with(mapping, "maprule = (uid={subject_rfc822_name\n"), "yes yes review no 0"},
		{"the accounts of the files", strings.NewReplacer(provider, "id_provider = files\n", mapping, "maprule = (bob)\n").Replace(sssdGood), "yes yes yes no 0"},

		{"cached logins", with(provider, provider+"cache_credentials = True\n"), "yes yes yes yes 0"},
		{"no cached logins", with(provider, provider+"cache_credentials = FALSE\n"), "yes yes yes no 0"},
		{"cached logins of a domain that is off", section("domain/old", "cache_credentials = true\n"), "yes yes yes yes 0"},
		{"neither true nor false", with(provider, provider+"cache_credentials = hunter2\n"), "no yes review yes 0"},
		{"for a day", with(pam, pam+"offline_credentials_expiration = 1\n"), "yes yes yes no 1"},
		{"for some days", with(pam, pam+"offline_credentials_expiration = 30\n"), "yes yes yes no 30"},
		{"in another notation", with(pam, pam+"offline_credentials_expiration = 01\n"), "yes yes yes no "},
		{"no number", with(pam, pam+"offline_credentials_expiration = hunter2\n"), "no yes yes no "},
		{"the most days", with(pam, pam+"offline_credentials_expiration = 2147483647\n"), "yes yes yes no 2147483647"},
		{"more days than that", with(pam, pam+"offline_credentials_expiration = 2147483648\n"), "no yes yes no "},
		{"in the section of the domain", with(provider, provider+"offline_credentials_expiration = 1\n"), "yes yes yes no 0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := sssdOf(t, map[string]string{SSSDConf: tt.text}).said(); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestSSSDPlaces(t *testing.T) {
	t.Parallel()
	c := sssdOf(t, map[string]string{SSSDConf: sssdGood + "[domain/b]\ncache_credentials = true\n[pam]\noffline_credentials_expiration = 1\n"})
	got := strings.Join([]string{c.CertLogin.Where, c.CertStatus.Where, c.CertMap.Where, c.CachedLogins.Where, c.OfflineDaysWhere}, " ")
	if want := strings.ReplaceAll("@:11 @:4 @:13 @:17 @:19", "@", SSSDConf); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// Of two lines with the same mistake it is always the same one.
	for range 20 {
		c := sssdOf(t, map[string]string{SSSDConf: "[sssd]\nservices = pam\ndomains = b, a, c\n[domain/c]\nid_provider = proxy\n[domain/a]\nid_provider = proxy\n[domain/b]\nid_provider = proxy\n[pam]\npam_cert_auth = true\n"})
		if want := SSSDConf + ":7"; c.CertLogin.Where != want {
			t.Fatalf("got %+v, want %s", c.CertLogin, want)
		}
	}
	for list, want := range map[string]string{
		"":             "login gdm-password sudo",
		"+xdm, -LOGIN": "gdm-password sudo xdm",
		"-sudo,":       "login gdm-password",
		"xdm":          "",
	} {
		c := sssdOf(t, map[string]string{SSSDConf: sssdGood + "[pam]\npam_p11_allowed_services = " + list + "\n"})
		var got []string
		for _, s := range []string{"login", "gdm-password", "sudo", "xdm", "sshd"} {
			if c.TakesCards(s) {
				got = append(got, s)
			}
		}
		if strings.Join(got, " ") != want || (c.CertLogin.Answer == SSSDYes) != (want != "") {
			t.Errorf("%q: %v %+v", list, got, c.CertLogin)
		}
	}
}

// The files of conf.d, and which of all files SSSD takes, by their owner and mode.
func TestSSSDFiles(t *testing.T) {
	t.Parallel()
	const dir = SSSDConfDir + "/"
	on, off := "[pam]\npam_cert_auth = true\n", "[pam]\npam_cert_auth = false\n"
	for _, tt := range []struct {
		name  string
		setup func(m *MemFS)
		want  string // of cert_login, and of the files that SSSD does not use
	}{
		{"a file over the main one", func(m *MemFS) { m.AddFile(dir+"a.conf", off, 0o600, 0, 0) }, "no " + dir + "a.conf:2"},
		{"the last one counts", func(m *MemFS) {
			m.AddFile(dir+"20.conf", on, 0o600, 0, 0).AddFile(dir+"10.conf", off, 0o400, 0, 0)
		}, "yes " + dir + "20.conf:2"},
		{"an order that depends on the language", func(m *MemFS) {
			m.AddFile(dir+"B.conf", on, 0o600, 0, 0).AddFile(dir+"a.conf", off, 0o600, 0, 0)
		}, "? " + dir + "B.conf:2 and " + dir + "a.conf:2 set the same key, and which of them SSSD reads last depends on the language of the system"},
		{"the same in both", func(m *MemFS) {
			m.AddFile(dir+"B.conf", off, 0o600, 0, 0).AddFile(dir+"a.conf", off, 0o600, 0, 0)
		}, "no " + dir + "a.conf:2"},
		{"other names", func(m *MemFS) {
			for _, name := range []string{".a.conf", "a.conf.bak", "a.CONF", "a"} {
				m.AddFile(dir+name, off, 0o600, 0, 0)
			}
		}, "yes " + SSSDConf + ":11"},
		{"a mode for others", func(m *MemFS) { m.AddFile(dir+"a.conf", off, 0o640, 0, 0) }, "yes " + SSSDConf + ":11 | SSSD does not use " + dir + "a.conf: its mode is 0640, where it may be for root only (0600)"},
		{"another owner", func(m *MemFS) { m.AddFile(dir+"a.conf", off, 0o600, 0, 990) }, "yes " + SSSDConf + ":11 | SSSD does not use " + dir + "a.conf: its owner and group are not both root"},
		{"a mistake", func(m *MemFS) { m.AddFile(dir+"a.conf", off+"hunter2\n", 0o600, 0, 0) }, "yes " + SSSDConf + ":11 | SSSD does not use " + dir + "a.conf: line 3 is neither a section nor a setting (key = value)"},
		{"a link", func(m *MemFS) {
			m.AddFile("/srv/a", off, 0o600, 0, 0).AddSymlink(dir+"a.conf", "/srv/a")
		}, "no " + dir + "a.conf:2"},
		{"a link to nothing and a directory", func(m *MemFS) { m.AddSymlink(dir+"a.conf", "/srv/a").AddDir(dir+"b.conf", 0o700, 0, 0) },
			"yes " + SSSDConf + ":11 | SSSD does not use " + dir + "a.conf: it is a link to nothing | SSSD does not use " + dir + "b.conf: it is not a regular file"},
		{"a mode for others of the main file", func(m *MemFS) { m.AddFile(SSSDConf, sssdGood, 0o644, 0, 0) }, "? SSSD does not start with " + SSSDConf + ": its mode is 0644, where it may be for root only (0600)"},
		{"a mode without reading", func(m *MemFS) { m.AddFile(SSSDConf, sssdGood, 0o200, 0, 0) }, "? SSSD does not start with " + SSSDConf + ": its mode is 0200, where it may be for root only (0600)"},
		{"a mode to execute", func(m *MemFS) { m.AddFile(SSSDConf, sssdGood, 0o700, 0, 0) }, "yes " + SSSDConf + ":11"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := NewMemFS().AddFile(SSSDConf, sssdGood, 0o600, 0, 0)
			tt.setup(m)
			c, err := ReadSSSDConfig(m)
			if err != nil {
				t.Fatal(err)
			}
			got := c.CertLogin.Answer + " " + c.CertLogin.Where
			if c.Problem != "" {
				got = "? " + c.Problem
			}
			if got = strings.Join(append([]string{got}, c.Passed...), " | "); got != tt.want || strings.Contains(got, "hunter2") {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}

	if c := sssdOf(t, nil); c.Present || c.said() != "no review review no 0" {
		t.Errorf("no files: %+v", c)
	}
	if c := sssdOf(t, map[string]string{dir + "a.conf": sssdGood}); !c.Present || c.said() != "yes yes yes no 0" {
		t.Errorf("only a file of conf.d: %+v", c)
	}
}

func TestSSSDUnreadable(t *testing.T) {
	t.Parallel()
	const snippet = SSSDConfDir + "/a.conf"
	for _, name := range []string{SSSDConf, SSSDConfDir, snippet} {
		m := NewMemFS().AddFile(SSSDConf, sssdGood, 0o600, 0, 0).AddFile(snippet, "[pam]\n", 0o600, 0, 0).SetError(name, fs.ErrPermission)
		if _, err := ReadSSSDConfig(m); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Only the files of SSSD: a link cannot make the parser read another secret.
	m := NewMemFS().AddFile("/etc/shadow", "root:hunter2\n", 0o600, 0, 0).AddSymlink(SSSDConf, "/etc/shadow")
	if _, err := ReadSSSDConfig(m); !errors.Is(err, ErrDenied) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a link to /etc/shadow: %v", err)
	}
	m = NewMemFS().AddFile(SSSDConf, sssdGood, 0o600, 0, 0).AddFile(snippet, sssdGood, 0o600, 0, 0)
	for _, name := range []string{SSSDConf, snippet} {
		if _, err := m.ReadFile(name); !errors.Is(err, ErrDenied) {
			t.Errorf("%s can be read in the usual way: %v", name, err)
		}
	}
}

// No text of a file comes out, whatever is in it.
func FuzzSSSDConfig(f *testing.F) {
	f.Add(sssdGood, "[pam]\npam_cert_auth = false\n")
	f.Add("/* x\n*/\n[pam] \n x = y\n", "[certmap/a/b]\nmatchrule = <SAN>x\npriority = 1\n")
	f.Fuzz(func(t *testing.T, conf, snippet string) {
		const mark = "QZXJ"
		words := strings.NewReplacer("=", "= "+mark, "\n", "\n"+mark, "[", "["+mark, "]", mark+"]")
		for _, files := range []map[string]string{
			{SSSDConf: conf, SSSDConfDir + "/a.conf": snippet},
			{SSSDConf: words.Replace(conf), SSSDConfDir + "/a.conf": snippet},
			{SSSDConf: conf, SSSDConfDir + "/a.conf": words.Replace(snippet)},
			{SSSDConf: sssdGood, SSSDConfDir + "/a.conf": mark + conf},
		} {
			m := NewMemFS()
			for name, text := range files {
				m.AddFile(name, text, 0o600, 0, 0)
			}
			c, err := ReadSSSDConfig(m)
			if err != nil {
				if strings.Contains(err.Error(), mark) {
					t.Fatal(err)
				}
				continue
			}
			c.cards = nil // only for TakesCards
			if all := fmt.Sprintf("%+v", c); strings.Contains(strings.ToUpper(all), mark) && !strings.Contains(strings.ToUpper(conf+snippet), mark) {
				t.Fatalf("a text of the file is in the answers: %s", all)
			}
		}
	})
}
