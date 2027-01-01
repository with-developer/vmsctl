package engine_test

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/with-developer/vmsctl/internal/engine"
)

// paramProfile is a pack's profile with one control that maps check with the parameters, the YAML of a map ("" for none).
func paramProfile(check, params string) map[string]string {
	s := "id: x-acme-baseline\nrevision: 1\ntitle: Acme baseline\ncontrols:\n  - id: A-01\n    title: A control\n    severity: high\n    checks: [" + check + "]\n"
	if params != "" {
		s += "    params:\n      " + check + ": " + params + "\n"
	}
	return map[string]string{"x-acme-baseline.yaml": s}
}

// These are the checks whose parameters a pack sets. Before you add one: can a value of it pick a file to read, or make the check show a
// secret (ADR 0012, the amendment)?
func TestWhichParametersOnlyAProfileSets(t *testing.T) {
	t.Parallel()
	want := []string{
		"accounts.libuser-hash style",
		"accounts.lockout-setting pattern", "accounts.lockout-setting setting",
		"accounts.pam-file-faillock file", "accounts.pam-file-hash file", "accounts.pam-file-hash hash", "accounts.pam-file-hash min_rounds", "accounts.pam-file-pwquality file",
		"accounts.pwquality-file-setting file", "accounts.pwquality-file-setting max", "accounts.pwquality-file-setting min", "accounts.pwquality-file-setting setting",
		"env.umask-file file",
		"files.aide-attribute attribute", "files.libraries-group what", "files.libraries-not-writable what", "files.libraries-owner what",
		"files.no-shosts name", "files.sshd-config-owned what",
		"mac.selinux-policy policy",
		"services.desktop-setting pattern", "services.desktop-setting setting", "services.desktop-setting-locked setting",
		"services.unit-active unit", "services.uses-crypto-policy program",
		"ssh.crypto-policy-client-algorithms allowed", "ssh.crypto-policy-client-algorithms list", "ssh.crypto-policy-server-algorithms allowed", "ssh.crypto-policy-server-algorithms list",
		"ssh.match-setting pattern", "ssh.match-setting pattern_2", "ssh.match-setting setting", "ssh.match-setting setting_2",
		"ssh.setting pattern", "ssh.setting pattern_2", "ssh.setting setting", "ssh.setting setting_2",
		"sysctl.parameter name", "sysctl.parameter value",
	}
	var got []string
	for id, c := range builtin(t).Checks {
		for name, ps := range c.Params {
			if ps.FromProfile != "" {
				got = append(got, id+" "+name)
			}
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("marked from_profile:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestAPackSetsTheParametersThatOnlyAProfileSets(t *testing.T) {
	t.Parallel()
	for _, tc := range [][2]string{
		{"sysctl.parameter", `{name: kernel.kexec_load_disabled, value: "1"}`},
		{"sysctl.parameter", `{name: kernel.core_pattern, value: "|/bin/false"}`},
		{"ssh.setting", `{setting: permitemptypasswords, pattern: "no"}`},
		{"ssh.setting", `{setting: x11forwarding, pattern: "no", setting_2: loglevel, pattern_2: "info|verbose"}`},
		{"ssh.match-setting", `{setting: loglevel, pattern: "(info|verbose)"}`},
		{"services.unit-active", `{unit: firewalld.service}`},
		{"services.unit-active", `{unit: "getty@tty1.service"}`},
		{"services.unit-active", `{unit: "srv-my\\x2ddata.mount"}`},
		{"accounts.lockout-setting", `{setting: deny, pattern: "[1-3]"}`},
		{"accounts.pwquality-file-setting", `{setting: minlen, min: "15"}`},
		{"accounts.pwquality-file-setting", `{setting: ucredit, max: "-1", file: /etc/security/pwquality.conf}`},
		{"accounts.pwquality-file-setting", `{setting: difok, min: "1", max: "8", file: /etc/security/pwquality.conf.d/50-acme.conf}`},
	} {
		if _, err := builtin(t).Extend(source(nil, paramProfile(tc[0], tc[1]))); err != nil {
			t.Errorf("%s %s: %v", tc[0], tc[1], err)
		}
	}
}

func TestAPacksParametersAreHeldToWhatTheCheckKnows(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 201)
	for name, tc := range map[string]struct{ check, params, want string }{
		// A parameter with a meaning of its own, or one that nobody marked, keeps its default.
		"a mode of evaluation":      {"accounts.pam-unix-hash", `{pattern: ".*"}`, "a profile sets those that mean nothing without it"},
		"the path of a watch":       {"audit.path-audited", `{path: /etc/shadow}`, "a profile sets those that mean nothing without it"},
		"the paths of a file check": {"files.path-perms", `{paths: /etc/shadow, mode: "0000"}`, "a profile sets those that mean nothing without it"},
		"an unknown parameter":      {"sysctl.parameter", `{name: net.ipv4.ip_forward, value: "0", source: /etc/shadow}`, "source"},
		"a number for a string":     {"sysctl.parameter", `{name: net.ipv4.ip_forward, value: 0}`, "must be a string"},
		"a list for a string":       {"sysctl.parameter", `{name: [net.ipv4.ip_forward], value: "0"}`, "must be a string"},
		"null":                      {"sysctl.parameter", `{name: net.ipv4.ip_forward, value: null}`, "must be a string"},
		"no parameters":             {"sysctl.parameter", "", "sysctl.parameter needs the parameter name, which only a profile sets"},
		"no value":                  {"sysctl.parameter", `{name: net.ipv4.ip_forward}`, "needs the parameter value"},
		"an empty value":            {"sysctl.parameter", `{name: net.ipv4.ip_forward, value: ""}`, "needs the parameter value"},
		"no unit":                   {"services.unit-active", "", "needs the parameter unit"},
		"no pattern":                {"ssh.setting", `{setting: loglevel}`, "needs the parameter pattern"},
		"the second without its":    {"ssh.setting", `{setting: loglevel, pattern: info, setting_2: usepam}`, "needs the parameter pattern_2"},
		"a pattern for nothing":     {"ssh.match-setting", `{setting: loglevel, pattern: info, pattern_2: "yes"}`, "needs the parameter setting_2"},
		"neither min nor max":       {"accounts.pwquality-file-setting", `{setting: minlen}`, "needs the parameter max"},
		"an unknown kernel param":   {"sysctl.parameter", `{name: kernel.kexec_load_disable, value: "1"}`, `name cannot be "kernel.kexec_load_disable": it is none of the names`},
		"a kernel param not read":   {"sysctl.parameter", `{name: kernel.hostname, value: web1}`, "none of the names"},
		"core_pattern and more":     {"sysctl.parameter", `{name: kernel.core_pattern, value: "|/usr/bin/dump --token x"}`, "must match"},
		"a misspelled keyword":      {"ssh.match-setting", `{setting: permitemptypassword, pattern: "no"}`, "none of the names"},
		"an upper-case keyword":     {"ssh.match-setting", `{setting: PermitEmptyPasswords, pattern: "no"}`, "none of the names"},
		"the old name":              {"ssh.match-setting", `{setting: challengeresponseauthentication, pattern: "no"}`, "none of the names"},
		"a misspelled second":       {"ssh.match-setting", `{setting: loglevel, pattern: info, setting_2: usepams, pattern_2: "yes"}`, "none of the names"},
		"a command":                 {"ssh.match-setting", `{setting: forcecommand, pattern: "internal-sftp"}`, "none of the names"},
		"an environment":            {"ssh.setting", `{setting: setenv, pattern: ".*"}`, "none of the names"},
		"a faillock name":           {"accounts.lockout-setting", `{setting: denny, pattern: "3"}`, "none of the names"},
		"a list of words":           {"accounts.pwquality-file-setting", `{setting: badwords, min: "0"}`, "none of the names"},
		"another file":              {"accounts.pwquality-file-setting", `{setting: minlen, min: "15", file: /etc/shadow}`, "file cannot be"},
		"a file beside it":          {"accounts.pwquality-file-setting", `{setting: minlen, min: "15", file: /etc/security/pwquality.conf.d/../../shadow}`, "file cannot be"},
		"not a number":              {"accounts.pwquality-file-setting", `{setting: minlen, min: "15 || true"}`, "min cannot be"},
		"a huge number":             {"accounts.pwquality-file-setting", `{setting: minlen, min: "99999999999999999999"}`, "min cannot be"},
		"a unit that is a path":     {"services.unit-active", `{unit: /etc/passwd}`, "unit cannot be"},
		"a unit without a suffix":   {"services.unit-active", `{unit: firewalld}`, "unit cannot be"},
		"a line after the unit":     {"services.unit-active", `{unit: "a.service\n"}`, "unit cannot be"},
		"closing the group":         {"ssh.setting", `{setting: permitrootlogin, pattern: "no)|(.*"}`, "not a regular expression"},
		"an open quotation":         {"ssh.setting", `{setting: permitrootlogin, pattern: '\Qno'}`, "not a regular expression"},
		"no expression":             {"accounts.lockout-setting", `{setting: deny, pattern: "[1-3"}`, "not a regular expression"},
		"an expression of Perl":     {"accounts.lockout-setting", `{setting: deny, pattern: "(?=3)."}`, "not a regular expression"},
		"a long expression":         {"accounts.lockout-setting", `{setting: deny, pattern: ` + long + `}`, "at most 200 characters"},
		"a big expression":          {"accounts.lockout-setting", `{setting: deny, pattern: "([0-9]{30}){30}([0-9]{30}){30}([0-9]{30}){30}([0-9]{30}){30}([0-9]{30}){30}([0-9]{30}){30}"}`, "repeats too much"},
		"a long value":              {"sysctl.parameter", `{name: kernel.core_pattern, value: ` + long + `}`, "more than 200 bytes"},
		"a control character":       {"sysctl.parameter", `{name: kernel.core_pattern, value: "core\e[2J"}`, "has a control character"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := builtin(t).Extend(source(nil, paramProfile(tc.check, tc.params)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
			if err != nil && strings.ContainsRune(err.Error(), '\x1b') {
				t.Errorf("the error has the control character: %q", err)
			}
		})
	}
}

// The keys that open and limit a parameter are for the built-in checks. A pack's check with an expression that compiles alone and not where
// it is used, or that is big, does not get as far as using it.
func TestAPacksCheckCannotMarkItsParameters(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"from_profile: required", "from_profile: optional, matches: 'a\\Qb'", "one_of: [a]", "one_of: []", `matches: "(((a{10}){10}){10})"`, "pattern: true"} {
		spec := packCheck + "params:\n  word: {type: string, default: \"\", description: a word, " + key + "}\n"
		_, err := builtin(t).Extend(source(map[string]string{"x-acme/motd-present.yaml": spec}, paramProfile("x-acme.motd-present", "{word: a}")))
		if err == nil || !strings.Contains(err.Error(), "are only for built-in checks") {
			t.Errorf("%s: %v", key, err)
		}
	}
}

// A built-in rule file that marks a parameter wrongly does not load.
func TestMarksOfAParameter(t *testing.T) {
	t.Parallel()
	load := func(params string) error {
		check := strings.Replace(packCheck, "x-acme.motd-present", "files.motd-present", 1) + "params:\n  word: {type: string, default: \"\", description: d, from_profile: required}\n  other: " + params + "\n"
		_, err := engine.Load(fstest.MapFS{"files/motd-present.yaml": {Data: []byte(check)}}, fstest.MapFS{})
		return err
	}
	if err := load(`{type: string, default: "", description: d, from_profile: with word, one_of: [a, b]}`); err != nil {
		t.Error(err)
	}
	for params, want := range map[string]string{
		`{type: string, default: "b", description: d, from_profile: required}`:                 "with an empty default",
		`{type: int, default: 1, description: d, from_profile: required}`:                      "with an empty default",
		`{type: string, default: "", description: d, one_of: [a]}`:                             "need from_profile",
		`{type: string, default: "", description: d, from_profile: required, matches: "("}`:    "matches:",
		`{type: string, default: "", description: d, from_profile: required, matches: 'a\Qb'}`: "matches:",
		`{type: string, default: "", description: d, from_profile: always}`:                    "from_profile must be",
		`{type: string, default: "", description: d, from_profile: with}`:                      "from_profile must be",
		`{type: string, default: "", description: d, from_profile: with nothing}`:              "from_profile must be",
		`{type: string, default: "", description: d, from_profile: with other}`:                "from_profile must be",
		`{type: string, default: "", description: d, from_profile: required word}`:             "from_profile must be",
	} {
		if err := load(params); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", params, err, want)
		}
	}
}

// The parameters are part of what a control asks for: the digest that a waiver names changes with them.
func TestTheProfileDigestCoversThePacksParameters(t *testing.T) {
	t.Parallel()
	digest := func(value string) string {
		c := builtin(t)
		if _, err := c.Extend(source(nil, paramProfile("sysctl.parameter", `{name: net.ipv4.ip_forward, value: "`+value+`"}`))); err != nil {
			t.Fatal(err)
		}
		return c.ProfileDigest(c.Profiles["x-acme-baseline"])
	}
	if digest("0") == digest("1") {
		t.Error("the same digest for two values")
	}
}
