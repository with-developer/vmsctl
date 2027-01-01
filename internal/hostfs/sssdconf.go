package hostfs

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The configuration of SSSD. Its files hold the passwords that SSSD asks a directory with (ldap_default_authtok), so they are on the denylist (ADR 0004)
// and only this parser reads them.
const (
	SSSDConf    = "/etc/sssd/sssd.conf"
	SSSDConfDir = "/etc/sssd/conf.d"

	sssdMaxFiles = 1000
	sssdMaxKey   = 1000 // libini_config takes 1023 bytes
	sssdMaxValue = 4096 // of a value that an answer needs: an expression in a matchrule takes far more memory than its length
)

// The answers of an SSSDAnswer.
const (
	SSSDYes    = "yes"
	SSSDNo     = "no"
	SSSDReview = "review" // a person has to say
)

// SSSDAnswer is what the configuration says to one question.
type SSSDAnswer struct {
	Answer string
	// Why is a reason in words of vmsctl, never a text of the file. "" when the answer needs none.
	Why string
	// Where is the file and the line that decides, "" when there is none.
	Where string
}

// SSSDConfig is what the configuration files of SSSD say, as SSSD itself puts them together: answers, places and a number. It has no other text of
// the files, as any line of them can be a password, also one with a mistake.
type SSSDConfig struct {
	// Present is true when there is a file that SSSD looks at.
	Present bool
	// Problem says why there are no answers: SSSD does not take the configuration, or something in it is written in a way that vmsctl does not follow.
	Problem string
	// Passed are the files of /etc/sssd/conf.d that SSSD does not use, with the reason.
	Passed []string
	// CertLogin is whether SSSD answers PAM for a login with a certificate (pam_cert_auth); "review" when vmsctl does not know.
	CertLogin SSSDAnswer
	// BySocket is true when CertLogin is no only because the service for PAM is not in the list of services. systemd can start it instead (sssd-pam.socket).
	BySocket bool
	// CertStatus is whether the certificate of a login is checked with its issuer over OCSP, with SHA-512.
	CertStatus SSSDAnswer
	// CertMap is whether a rule of the configuration says which account a certificate is for.
	CertMap SSSDAnswer
	// CachedLogins is whether a section turns on cache_credentials.
	CachedLogins SSSDAnswer
	// OfflineDays is how many days a cached login is good for (offline_credentials_expiration): a number, 0 for ever, or "" when the value is not a plain number.
	OfflineDays string
	// OfflineDaysWhere is the line that sets it, "" when none does.
	OfflineDaysWhere string

	// cards are the PAM services that SSSD takes a card for, and cardDomains the domains, in lower case.
	cards, cardDomains []string
}

// TakesCards reports whether SSSD takes a card in a PAM service.
func (c *SSSDConfig) TakesCards(service string) bool { return slices.Contains(c.cards, service) }

// TakesCardsOf reports whether SSSD takes a card of a user in one of some domains, separated by commas: the option domains of pam_sss.
func (c *SSSDConfig) TakesCardsOf(domains string) bool {
	return slices.ContainsFunc(sssdList(domains), func(name string) bool { return slices.Contains(c.cardDomains, strings.ToLower(name)) })
}

// sssdCardServices are those without a setting (SSSD 2.9).
var sssdCardServices = []string{"login", "su", "su-l", "gdm-smartcard", "gdm-password", "kdm", "sudo", "sudo-i", "gnome-screensaver", "polkit-1"}

// ReadSSSDConfig reads the configuration of SSSD as the SSSD of Enterprise Linux 9 does, which we compared it with (2.9.9): /etc/sssd/sssd.conf, and over it
// the files of /etc/sssd/conf.d. An error is one of reading a file; it has the name of the file and no text of it.
func ReadSSSDConfig(fsys FS) (*SSSDConfig, error) {
	sr, ok := fsys.(sensitiveReader)
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: SSSDConf, Err: errors.ErrUnsupported}
	}
	r := &sssdReader{fsys: fsys, sr: sr, out: &SSSDConfig{}, sections: map[string]*sssdSection{}}
	if err := r.files(); err != nil {
		return nil, err
	}
	if r.out.Present && r.out.Problem == "" {
		r.answers()
		r.out.Problem = r.problem
	}
	if !r.out.Present {
		none := SSSDAnswer{Answer: SSSDNo, Why: "there is no " + SSSDConf}
		review := SSSDAnswer{Answer: SSSDReview, Why: none.Why}
		r.out.CertLogin, r.out.CachedLogins, r.out.CertStatus, r.out.CertMap, r.out.OfflineDays = none, none, review, review, "0"
	}
	if p := r.out.Problem; p != "" {
		r.out = &SSSDConfig{Present: true, Problem: p, Passed: r.out.Passed}
	}
	return r.out, nil
}

// sssdValue is a value of a key, and the file and line that it is from.
type sssdValue struct {
	text, file string
	line       int
}

func (v sssdValue) where() string {
	if v.file == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d", v.file, v.line)
}

// sssdSection is a section of all files together. Names of sections and keys do not depend on the case of their letters.
type sssdSection struct {
	name string // in lower case
	at   sssdValue
	// keys have the values of a key, one for each file that sets it, in the order of the files.
	keys map[string][]sssdValue
}

type sssdReader struct {
	fsys     FS
	sr       sensitiveReader
	out      *SSSDConfig
	sections map[string]*sssdSection
	order    []*sssdSection
	problem  string // the first thing that keeps the answers from being known
}

// files reads the files and puts their sections together.
func (r *sssdReader) files() error {
	fi, err := r.fsys.Stat(SSSDConf)
	switch {
	case err == nil:
		r.out.Present = true
		if why := sssdRefuses(fi); why != "" {
			r.out.Problem = "SSSD does not start with " + SSSDConf + ": " + why
			return nil
		}
		refused, err := r.file(SSSDConf)
		if err != nil {
			return err
		}
		if refused != "" {
			r.out.Problem = "SSSD does not start with " + SSSDConf + ": " + refused
		}
	case !IsMissing(err):
		return err
	}
	entries, more, err := ReadDirN(r.fsys, SSSDConfDir, sssdMaxFiles)
	if err != nil {
		if IsMissing(err) {
			return nil
		}
		return err
	}
	if more {
		return fmt.Errorf("%s has more than %d files", SSSDConfDir, sssdMaxFiles)
	}
	slices.SortFunc(entries, func(a, b FileInfo) int { return cmp.Compare(a.Name(), b.Name()) })
	for _, e := range entries {
		base := e.Name()
		if base[0] == '.' || !strings.HasSuffix(base, ".conf") {
			continue
		}
		name := SSSDConfDir + "/" + base
		fi, err := r.fsys.Stat(name)
		switch {
		case IsMissing(err):
			r.pass(name, "it is a link to nothing")
			continue
		case err != nil:
			return err
		case !fi.IsRegular():
			r.pass(name, "it is not a regular file")
			continue
		}
		if why := sssdRefuses(fi); why != "" {
			r.pass(name, why)
			continue
		}
		refused, err := r.file(name)
		if err != nil {
			return err
		}
		if refused != "" {
			r.pass(name, refused)
			continue
		}
		r.out.Present = true
	}
	r.out.Present = r.out.Present || len(r.out.Passed) > 0
	return nil
}

func (r *sssdReader) pass(name, why string) {
	r.out.Passed = append(r.out.Passed, "SSSD does not use "+name+": "+why)
}

// sssdRefuses says why SSSD does not read a file with this owner and mode. The bits that it looks at are all but those to write and execute of the owner.
func sssdRefuses(fi FileInfo) string {
	if fi.UID != 0 || fi.GID != 0 {
		return "its owner and group are not both root"
	}
	if fi.Perm()&0o477 != 0o400 {
		return fmt.Sprintf("its mode is %04o, where it may be for root only (0600)", fi.Perm())
	}
	return ""
}

// notFollowed notes something that vmsctl does not follow.
func (r *sssdReader) notFollowed(why string) {
	r.out.Problem = cmp.Or(r.out.Problem, why)
}

const sssdSpace = " \t\n\v\f\r"

var (
	// sssdName is a name of a section that SSSD surely keeps as it is: others, such as one with a comma, break its database.
	sssdName = regexp.MustCompile(`^[A-Za-z0-9_.@-]+([ /][A-Za-z0-9_.@-]+)*$`)
	// sssdKey is the same for a key. A comment that does not begin at the start of the line is a key for SSSD, which does no harm.
	sssdKey = regexp.MustCompile(`^(#.*|[A-Za-z0-9_][A-Za-z0-9_.-]*( [A-Za-z0-9_.-]+)*)$`)
	// sssdUsed are the keys that an answer needs. The value of no other key is kept: it can be a password.
	sssdUsed = []string{"access_provider", "auth_provider", "cache_credentials", "certificate_verification", "chpass_provider", "config_file_version", "domain_type",
		"domains", "enabled", "id_provider", "local_auth_policy", "maprule", "matchrule", "offline_credentials_expiration", "p11_child_timeout", "pam_app_services",
		"pam_cert_auth", "pam_cert_verification", "pam_p11_allowed_services", "priority", "proxy_lib_name", "proxy_pam_target", "services", "user"}
	// sssdReserved are the keys that mean something else to its database.
	sssdReserved = []string{"cn", "dn", "changetype", "distinguishedname", "objectclass"}
)

// file reads a file as libini_config does for SSSD, and adds its sections unless there is a mistake, for which the whole file is refused.
func (r *sssdReader) file(name string) (refused string, err error) {
	data, err := r.sr.readSSSD(name)
	if err != nil {
		return "", err
	}
	defer clear(data)
	rest := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	switch {
	case len(data) == 0:
		return "it is empty", nil
	case !utf8.Valid(rest) || bytes.IndexByte(rest, 0) >= 0:
		r.notFollowed(name + " has bytes that are not text in UTF-8")
		return "", nil
	}
	var (
		own     []*sssdSection
		byName  = map[string]*sssdSection{}
		section *sssdSection
		n       int
		comment bool // in one that /* began
		odd     string
	)
	open := func(name string, at sssdValue) {
		if section = byName[name]; section == nil {
			section = &sssdSection{name: name, at: at, keys: map[string][]sssdValue{}}
			byName[name], own = section, append(own, section)
		}
	}
	for l := range bytes.Lines(rest) {
		n++
		at := sssdValue{file: name, line: n}
		line := strings.TrimRight(string(l), "\r\n")
		mistake := func(what string) string { return fmt.Sprintf("line %d %s", n, what) }
		ends := strings.HasSuffix(strings.TrimRight(line, sssdSpace), "*/")
		switch {
		case comment:
			comment = !ends || len(strings.TrimRight(line, sssdSpace)) < 3
			continue
		case line == "" || line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//"):
			continue
		case strings.HasPrefix(line, "/*"):
			comment = !ends || len(strings.TrimRight(line, sssdSpace)) < 4
			continue
		case strings.Trim(line, sssdSpace) == "":
			continue
		case line[0] == '[':
			title := strings.TrimRight(line, sssdSpace)
			if !strings.HasSuffix(title, "]") {
				return mistake("has a section without a ] at its end"), nil
			}
			if title = strings.Trim(title[1:max(1, len(title)-1)], sssdSpace); title == "" {
				return mistake("has a section without a name"), nil
			}
			if len(title) > sssdMaxKey || !sssdName.MatchString(title) {
				odd = cmp.Or(odd, fmt.Sprintf("%s:%d: the name of the section is written in a way that vmsctl does not follow", name, n))
			}
			open(strings.ToLower(title), at)
			continue
		}
		text := strings.TrimLeft(line, " \t")
		if strings.ContainsRune("\v\f\r", rune(text[0])) {
			return mistake("begins with a character that is not allowed there"), nil
		}
		key, value, found := strings.Cut(text, "=")
		if key = strings.TrimRight(key, sssdSpace); !found || key == "" {
			return mistake("is neither a section nor a setting (key = value)"), nil
		}
		if len(key) > sssdMaxKey || !sssdKey.MatchString(key) || slices.Contains(sssdReserved, strings.ToLower(key)) {
			odd = cmp.Or(odd, fmt.Sprintf("%s:%d: the name of the setting is written in a way that vmsctl does not follow", name, n))
			continue
		}
		if section == nil {
			open("default", at)
		}
		if key = strings.ToLower(key); slices.Contains(sssdUsed, key) {
			if at.text = strings.Trim(value, sssdSpace); len(at.text) > sssdMaxValue {
				odd = cmp.Or(odd, fmt.Sprintf("%s:%d: the value is longer than vmsctl reads (%d bytes)", name, n, sssdMaxValue))
				continue
			}
			section.keys[key] = []sssdValue{at}
		}
	}
	if comment {
		return "a comment that begins with /* does not end", nil
	}
	if odd != "" {
		r.notFollowed(odd)
		return "", nil
	}
	for _, s := range own {
		all := r.sections[s.name]
		if all == nil {
			r.sections[s.name], r.order = s, append(r.order, s)
			continue
		}
		for key, v := range s.keys {
			all.keys[key] = append(all.keys[key], v...)
		}
	}
	return "", nil
}

// get is the value of a key, with the text "" when it has none. Of several files the last one counts. SSSD sorts them by the rules of the language of the
// system, so files that disagree count as a problem when another language may turn them around.
func (r *sssdReader) get(section, key string) sssdValue {
	s := r.sections[section]
	if s == nil || len(s.keys[key]) == 0 {
		return sssdValue{}
	}
	values := s.keys[key]
	last := values[len(values)-1]
	for _, v := range values {
		if v.text != last.text && v.file != SSSDConf && !sssdSurelyBefore(v.file, last.file) {
			r.unknown(fmt.Sprintf("%s and %s set the same key, and which of them SSSD reads last depends on the language of the system", v.where(), last.where()))
		}
	}
	if last.text == "" { // SSSD takes this for no line at all
		return sssdValue{}
	}
	return last
}

func (r *sssdReader) unknown(why string) { r.problem = cmp.Or(r.problem, why) }

// sssdSurelyBefore reports whether a sorts before b in every language: the first characters that differ are both digits, or digits and small letters.
func sssdSurelyBefore(a, b string) bool {
	plain := func(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' }
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return plain(a[i]) && plain(b[i]) && a[i] < b[i]
		}
	}
	return false
}

// sssdList splits a list as SSSD does.
func sssdList(s string) (out []string) {
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.Trim(item, sssdSpace); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// sssdDomain is a domain that SSSD uses.
type sssdDomain struct {
	provider string
	at       sssdValue // what decides about cards
	cards    bool      // whether its users can log in with a card
}

// sssdProviders are the values of id_provider.
var sssdProviders = []string{"ad", "files", "ipa", "ldap", "proxy"}

// cards reports whether the users of a domain can log in with a card, by local_auth_policy (SSSD 2.9), and the line that decides. SSSD checks the card itself
// when the policy is "only" or has "enable:smartcard", and always for the accounts of the files. Otherwise the server has to take it, over Kerberos.
func (r *sssdReader) domainCards(section string, provider sssdValue) (bool, sssdValue) {
	policy, auth := r.get(section, "local_auth_policy"), r.get(section, "auth_provider")
	if provider.text == "files" {
		return true, provider
	}
	local := strings.EqualFold(policy.text, "only")
	for _, option := range sssdList(policy.text) {
		if lower := strings.ToLower(option); !strings.Contains(lower, "passkey") && strings.Contains(lower, "smartcard") {
			local = strings.Contains(option, "enable")
		}
	}
	if auth.text == "" {
		auth = provider
	}
	if local || slices.Contains([]string{"ad", "ipa", "krb5"}, auth.text) {
		return true, provider
	}
	if policy.text != "" {
		return false, policy
	}
	return false, auth
}

// proxyStarts reports whether a domain has what the provider proxy needs, if it uses that.
func (r *sssdReader) proxyStarts(section, provider string) bool {
	if provider == "proxy" && r.get(section, "proxy_lib_name").text == "" {
		return false
	}
	auth := cmp.Or(r.get(section, "auth_provider").text, provider)
	if !slices.Contains([]string{auth, r.get(section, "access_provider").text, r.get(section, "chpass_provider").text}, "proxy") {
		return true
	}
	policy := strings.ToLower(r.get(section, "local_auth_policy").text)
	return r.get(section, "proxy_pam_target").text != "" || policy == "only" || strings.Contains(policy, "enable:")
}

// domains are the domains that SSSD uses, by their names in lower case. why says why it does not start, "" when it does as far as this goes.
func (r *sssdReader) domains() (used map[string]sssdDomain, why, where string) {
	list := r.get("sssd", "domains")
	on := map[string]bool{}
	for _, name := range sssdList(list.text) {
		if name = strings.ToLower(name); on[name] {
			return nil, "the list of domains has one twice, and SSSD does not start with it", list.where()
		}
		on[name] = true
	}
	for _, s := range r.order {
		name, isDomain := strings.CutPrefix(s.name, "domain/")
		if !isDomain || strings.Contains(name, "/") {
			continue
		}
		if enabled := r.get(s.name, "enabled"); enabled.text != "" {
			value, ok := sssdBool(enabled.text)
			if !ok {
				return nil, "enabled is neither true nor false, and SSSD does not start with it", enabled.where()
			}
			on[name] = value
		}
	}
	used = map[string]sssdDomain{}
	for _, name := range slices.Sorted(maps.Keys(on)) {
		if !on[name] {
			continue
		}
		section := "domain/" + name
		provider := r.get(section, "id_provider")
		if _, ok := sssdBool(cmp.Or(r.get(section, "cache_credentials").text, "false")); !ok || provider.text == "" {
			continue // SSSD leaves the domain out
		}
		if !slices.Contains(sssdProviders, provider.text) {
			return nil, "id_provider of a domain is none that SSSD has, and SSSD does not start with it", provider.where()
		}
		if auth := r.get(section, "auth_provider"); auth.text != "" && !slices.Contains(sssdProviders, auth.text) && auth.text != "krb5" && !strings.EqualFold(auth.text, "none") {
			return nil, "auth_provider of a domain is none that SSSD has, and SSSD does not start with it", auth.where()
		}
		if !r.proxyStarts(section, provider.text) {
			return nil, "a domain with the provider proxy has no proxy_lib_name or no proxy_pam_target, and SSSD does not start with it", provider.where()
		}
		d := sssdDomain{provider: provider.text}
		d.cards, d.at = r.domainCards(section, provider)
		used[name] = d
	}
	if len(used) == 0 {
		return nil, "no domain is turned on that SSSD can use", list.where()
	}
	return used, "", ""
}

// sssdBool reads a value as SSSD does.
func sssdBool(s string) (value, ok bool) {
	s = strings.ToLower(s)
	return s == "true", s == "true" || s == "false"
}

// sssdNumber is a number in the notations of C. SSSD takes those of 32 bits.
var sssdNumber = regexp.MustCompile(`^[+-]?(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$`)

func isSSSDNumber(s string) bool {
	_, err := strconv.ParseInt(s, 0, 32)
	return err == nil && sssdNumber.MatchString(s)
}

// sssdPositive is a plain number above 0.
var sssdPositive = regexp.MustCompile(`^[1-9][0-9]*$`)

// plainDays is a number without another notation: SSSD reads 010 as 8.
var plainDays = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

func (r *sssdReader) answers() {
	out := r.out
	domains, why, where := r.domains()
	// Here an empty value is not the same as none.
	if s := r.sections["sssd"]; s != nil && len(s.keys["config_file_version"]) > 0 {
		if version := r.get("sssd", "config_file_version"); version.text != "2" {
			domains, why, where = nil, "config_file_version is not 2, and SSSD does not start with it", version.where()
		}
	}
	if user := r.get("sssd", "user"); user.text != "" && user.text != "root" && user.text != "sssd" {
		domains, why, where = nil, "user of [sssd] is neither root nor sssd, and SSSD does not start with it", user.where()
	}
	var other sssdValue // the domain_type of one that is not for accounts
	if why == "" {
		why = "no domain in use takes cards: with the provider ldap or proxy it needs local_auth_policy = enable:smartcard, or Kerberos"
		for _, name := range slices.Sorted(maps.Keys(domains)) {
			d, kind := domains[name], r.get("domain/"+name, "domain_type")
			switch {
			case !d.cards:
				where = cmp.Or(where, d.at.where())
			case kind.text != "" && !strings.EqualFold(kind.text, "posix"): // not for the logins that others are for
				other, d.cards = kind, false
				domains[name] = d
			default:
				out.cardDomains = append(out.cardDomains, name)
			}
		}
		if len(out.cardDomains) > 0 || other.text != "" {
			why, where = "", ""
		}
	}
	out.CertLogin = r.certLogin(why, where, other)
	out.CertStatus, out.CertMap = r.certStatus(), r.certMap(domains)

	out.CachedLogins = SSSDAnswer{Answer: SSSDNo, Why: "no line turns on cache_credentials"}
	for _, s := range r.order {
		// What is neither true nor false counts as true: SSSD leaves out a domain with it, and may not do so once it is put right.
		if v := r.get(s.name, "cache_credentials"); v.text != "" && strings.ToLower(v.text) != "false" {
			out.CachedLogins = SSSDAnswer{Answer: SSSDYes, Where: v.where()}
			break
		}
	}
	days := r.get("pam", "offline_credentials_expiration")
	switch out.OfflineDaysWhere = days.where(); {
	case days.text == "":
		out.OfflineDays = "0"
	case plainDays.MatchString(days.text) && isSSSDNumber(days.text):
		out.OfflineDays = days.text
	}
}

// certLogin is the answer about a login with a certificate; why and where are those for which SSSD does not start, or takes no card for its domains, and other is the
// domain_type of a domain that is not for accounts.
func (r *sssdReader) certLogin(why, where string, other sssdValue) SSSDAnswer {
	no := func(why string, v sssdValue) SSSDAnswer {
		return SSSDAnswer{Answer: SSSDNo, Why: why, Where: v.where()}
	}
	on := r.get("pam", "pam_cert_auth")
	if value, ok := sssdBool(on.text); on.text == "" {
		return no("pam_cert_auth is not set in [pam]", on)
	} else if !ok {
		return no("pam_cert_auth is neither true nor false", on)
	} else if !value {
		return no("pam_cert_auth is false", on)
	}
	if why != "" {
		return SSSDAnswer{Answer: SSSDNo, Why: why, Where: where}
	}
	list := r.get("sssd", "services")
	services := sssdList(list.text)
	pams := 0
	for _, s := range services {
		if !slices.Contains([]string{"nss", "pam", "sudo", "autofs", "ssh", "pac", "ifp"}, strings.ToLower(s)) {
			return no("the list of services has one that SSSD does not know, and it does not start with it", list)
		}
		if s == "pam" {
			pams++
		}
	}
	if pams > 1 {
		return no("the list of services has pam twice, and SSSD does not start with it", list)
	}
	if days := r.get("pam", "offline_credentials_expiration"); days.text != "" && !isSSSDNumber(days.text) {
		return no("offline_credentials_expiration is no number, and the part of SSSD for PAM does not start with it", days)
	}
	allowed := r.get("pam", "pam_p11_allowed_services")
	var added, removed []string
	for _, s := range sssdList(allowed.text) {
		switch s[0] {
		case '+':
			added = append(added, s[1:])
		case '-':
			removed = append(removed, strings.ToLower(s[1:]))
		default:
			return no("pam_p11_allowed_services has an entry without + or -, and SSSD then takes a card in no service", allowed)
		}
	}
	for _, s := range slices.Concat(added, sssdCardServices) {
		if !slices.Contains(removed, strings.ToLower(s)) {
			r.out.cards = append(r.out.cards, s)
		}
	}
	if pams == 0 { // in this case only: SSSD looks for a program of this name
		r.out.BySocket = true
		return no("the list of services in [sssd] does not have pam", list)
	}
	// With these SSSD runs and may take no card. What they do is not followed.
	if apps := r.get("pam", "pam_app_services"); apps.text != "" {
		return SSSDAnswer{Answer: SSSDReview, Why: "vmsctl does not follow pam_app_services", Where: apps.where()}
	}
	if timeout := r.get("pam", "p11_child_timeout"); timeout.text != "" && (!sssdPositive.MatchString(timeout.text) || !isSSSDNumber(timeout.text)) {
		return SSSDAnswer{Answer: SSSDReview, Why: "p11_child_timeout is not a plain number above 0", Where: timeout.where()}
	}
	if len(r.out.cardDomains) == 0 {
		return SSSDAnswer{Answer: SSSDReview, Why: "vmsctl does not follow a domain_type other than posix", Where: other.where()}
	}
	return SSSDAnswer{Answer: SSSDYes, Where: on.where()}
}

// certStatus is the answer about the check of a certificate with its issuer. [pam] can have a list of its own, which then counts for logins instead.
func (r *sssdReader) certStatus() SSSDAnswer {
	general, login := r.get("sssd", "certificate_verification"), r.get("pam", "pam_cert_verification")
	if login.text != "" {
		if a := sssdVerification("pam_cert_verification", login); a.Answer != SSSDYes {
			return a
		}
	}
	if general.text == "" {
		return SSSDAnswer{Answer: SSSDReview, Why: "certificate_verification is not set in [sssd]"}
	}
	a := sssdVerification("certificate_verification", general)
	if login.text != "" && a.Answer == SSSDNo { // it does not count for logins
		a.Answer = SSSDReview
	}
	return a
}

// sssdVerification reads a list of options for the check of certificates. What is not known to keep the check as it is makes it one for a person.
func sssdVerification(key string, v sssdValue) SSSDAnswer {
	var digest, off, crl, odd bool
	for _, option := range sssdList(v.text) {
		name, value, hasValue := strings.Cut(option, "=")
		switch name = strings.ToLower(name); {
		case name == "ocsp_dgst":
			digest = value == "sha512"
		case name == "no_verification" && !hasValue:
			return SSSDAnswer{Answer: SSSDNo, Why: key + " has no_verification, with which SSSD takes any certificate", Where: v.where()}
		case name == "no_ocsp" && !hasValue:
			off = true
		case name == "crl_file":
			crl = true
			odd = odd || !strings.HasPrefix(value, "/")
		case name == "ocsp_default_responder" && strings.HasPrefix(value, "http"), name == "ocsp_default_responder_signing_cert" && value != "":
		default:
			odd = true
		}
	}
	switch {
	case off && !crl:
		return SSSDAnswer{Answer: SSSDNo, Why: key + " has no_ocsp and no list of revoked certificates (crl_file)", Where: v.where()}
	case off:
		return SSSDAnswer{Answer: SSSDReview, Why: key + " has no_ocsp: only a list of revoked certificates (crl_file) is looked at", Where: v.where()}
	case odd:
		return SSSDAnswer{Answer: SSSDReview, Why: key + " has an option that may weaken the check, or that vmsctl does not know", Where: v.where()}
	case !digest:
		return SSSDAnswer{Answer: SSSDReview, Why: key + " does not have ocsp_dgst=sha512", Where: v.where()}
	}
	return SSSDAnswer{Answer: SSSDYes, Where: v.where()}
}

// certMap is the answer about the rules that say which account a certificate is for, those of the domains that SSSD uses.
func (r *sssdReader) certMap(domains map[string]sssdDomain) SSSDAnswer {
	answer := SSSDAnswer{Answer: SSSDReview, Why: "there is no section [certmap/...]"}
	for _, s := range r.order {
		// With one that is no number, or too large, SSSD takes none of the rules.
		if p := r.get(s.name, "priority"); strings.HasPrefix(s.name, "certmap/") && p.text != "" && !sssdPriority.MatchString(p.text) {
			return SSSDAnswer{Answer: SSSDReview, Why: "the priority of a rule is not a plain number", Where: p.where()}
		}
	}
	rank := 0
	for _, s := range r.order {
		domain, isMap := strings.CutPrefix(s.name, "certmap/")
		if !isMap {
			continue
		}
		a := SSSDAnswer{Answer: SSSDReview, Where: s.at.where()}
		domain, rule, _ := strings.Cut(domain, "/")
		d, used := domains[domain]
		switch {
		case rule == "" || strings.Contains(rule, "/"):
			a.Why = "the name of the section [certmap/...] is not that of a domain and a rule"
		case !used:
			a.Why = "the rule is for a domain that SSSD does not use"
		case !d.cards:
			a.Why = "the rule is for a domain that takes no cards"
		case d.provider == "ipa":
			a.Why = "SSSD takes the rules of a domain of IPA from its server, not from this section"
		default:
			a.Answer, a.Why = r.certRule(s.name, domain, d.provider == "files" || d.provider == "proxy")
		}
		if a.Answer == SSSDYes {
			return a
		}
		n := 1
		if a.Answer == SSSDReview {
			n = 2
		}
		if n > rank {
			answer, rank = a, n
		}
	}
	return answer
}

var (
	sssdPriority = regexp.MustCompile(`^[0-9]{1,9}$`)
	// certTemplate is what stands for a part of the certificate (sss-certmap(5)).
	certTemplate = `\{(?:cert|cert!bin|cert!base64|(?:issuer|subject)_dn(?:!(?:ad_x500|ad|ad_ldap|nss_x500|nss|nss_ldap))?|subject_(?:rfc822_name|dns_name|pkinit_principal|nt_principal|principal)(?:\.short_name)?)\}`
	// certFilter is an LDAP filter of one comparison that has a part of the certificate.
	certFilter = `\([A-Za-z][A-Za-z0-9;-]*=[A-Za-z0-9:<>_.@-]*(?:` + certTemplate + `[A-Za-z0-9:<>_.@-]*)+\)`
	// certMapping are the rules that SSSD surely takes for a directory: one comparison, or some of which one has to hold.
	certMapping = regexp.MustCompile(`^(?:LDAP:)?(?:` + certFilter + `|\(\|(?:` + certFilter + `)+\))$`)
	// certUser is the same for the accounts of the files: a name.
	certUser = regexp.MustCompile(`^(?:LDAP:)?\((?:[A-Za-z0-9_.-]+|` + certTemplate + `)\)$`)
	// certPart is a part of a rule for which certificates count.
	certPart = regexp.MustCompile(`^<(ISSUER|SUBJECT|SAN|SAN:(?:Principal|ntPrincipalName|pkinitSAN|rfc822Name|dNSName)|KU|EKU)>([^<>]+)`)
	// certExpr has the characters of a regular expression that Go and glibc read in the same way.
	certExpr = regexp.MustCompile(`^[A-Za-z0-9 .,=@*+?^$()|/_\\:-]+$`)
	// certRepeat is a repetition of nothing, which glibc refuses and Go takes.
	certRepeat = regexp.MustCompile(`[\^$(|][*+?]`)
	certUsage  = map[string][]string{
		"KU":  {"digitalsignature", "nonrepudiation", "keyencipherment", "dataencipherment", "keyagreement", "keycertsign", "crlsign", "encipheronly", "decipheronly"},
		"EKU": {"serverauth", "clientauth", "codesigning", "emailprotection", "timestamping", "ocspsigning", "kpclientauth", "pkinit", "mssclogin"},
	}
)

// certRule reads the rule of a section. local is for accounts that are not in a directory.
func (r *sssdReader) certRule(section, domain string, local bool) (answer, why string) {
	match, mapping := r.get(section, "matchrule").text, r.get(section, "maprule").text
	if match != "" && !strings.Contains(match, ":") && match[0] != '<' && !strings.HasPrefix(match, "&&") && !strings.HasPrefix(match, "||") {
		return SSSDNo, "SSSD refuses the rule: its matchrule does not begin with a part such as <SAN> or <ISSUER>"
	}
	if only := r.get(section, "domains").text; only != "" && !strings.EqualFold(only, domain) {
		return SSSDReview, "domains of the rule is not the domain of the section"
	}
	if !certMatches(match) {
		return SSSDReview, "vmsctl cannot tell whether SSSD takes the matchrule"
	}
	switch {
	case local && mapping == "" && match == "", !local && mapping == "":
		return SSSDReview, "the rule has no maprule"
	case local && mapping == "": // the name of the rule is that of the account
	case local && !certUser.MatchString(mapping), !local && !certMapping.MatchString(mapping):
		return SSSDReview, "vmsctl cannot tell whether SSSD takes the maprule"
	}
	return SSSDYes, ""
}

// certMatches reports whether SSSD surely takes a matchrule; without one it has a default.
func certMatches(rule string) bool {
	if rule == "" {
		return true
	}
	if strings.ContainsFunc(rule, func(c rune) bool { return c >= utf8.RuneSelf }) {
		return false
	}
	rule = strings.TrimPrefix(rule, "KRB5:")
	if strings.HasPrefix(rule, "&&") || strings.HasPrefix(rule, "||") {
		rule = rule[2:]
	}
	if rule == "" {
		return false
	}
	for rule != "" {
		m := certPart.FindStringSubmatch(rule)
		if m == nil {
			return false
		}
		rule = rule[len(m[0]):]
		if usages := certUsage[m[1]]; usages != nil {
			for _, u := range sssdList(m[2]) {
				if !slices.Contains(usages, strings.ToLower(u)) {
					return false
				}
			}
			continue
		}
		if !certExpr.MatchString(m[2]) || certRepeat.MatchString(m[2]) {
			return false
		}
		if _, err := regexp.CompilePOSIX(m[2]); err != nil {
			return false
		}
	}
	return true
}

// sssdFile reports whether a file is one of the configuration of SSSD, or a copy of one: everything below /etc/sssd but the public certificates, sssd.conf in
// any directory, and the files of conf.d in one named like that of SSSD. In a directory such as tmpfiles.d, sshd.service.d or the conf.d of another program
// sssd.conf is a file of that program.
func sssdFile(name string) bool {
	if rest, ok := strings.CutPrefix(name, path.Dir(SSSDConf)+"/"); ok && !strings.HasPrefix(rest, "pki/") {
		return true
	}
	dir := path.Dir(name)
	if path.Base(dir) == path.Base(SSSDConfDir) && strings.HasPrefix(path.Base(path.Dir(dir)), "sssd") {
		return true
	}
	return strings.HasPrefix(path.Base(name), path.Base(SSSDConf)) && !strings.HasSuffix(dir, ".d")
}
