package collect

import (
	"slices"
	"strings"
	"testing"
)

// authRules turns "control module[@scope]" lines into the rules of an auth stack.
func authRules(lines ...string) []PAMRule {
	var rules []PAMRule
	for _, l := range lines {
		l, scope, _ := strings.Cut(l, "@")
		at := strings.LastIndex(l, " ")
		rules = append(rules, PAMRule{Type: "auth", Control: l[:at], Module: l[at+1:], Scope: scope})
	}
	return rules
}

// The results of whole stacks, as libpam 1.3.1 to 1.7.0 gives them. A module
// is named after what it returns.
func TestPAMEvaluate(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		rules []PAMRule
		ok    bool
		ran   string // indexes
	}{
		"empty":                                 {nil, false, ""},
		"required":                              {authRules("required success", "required success"), true, "0 1"},
		"a failure stays":                       {authRules("required auth_err", "required success"), false, "0 1"},
		"requisite ends":                        {authRules("requisite auth_err", "required success"), false, "0"},
		"sufficient ends":                       {authRules("sufficient success", "required auth_err"), true, "0"},
		"sufficient after a failure goes on":    {authRules("required auth_err", "sufficient success", "required success"), false, "0 1 2"},
		"nothing but ignored":                   {authRules("optional ignore", "required ignore"), false, "0 1"},
		"a jump is no success":                  {authRules("[success=1 default=ignore] success", "requisite auth_err"), false, "0"},
		"a jump to a success":                   {authRules("[success=1 default=ignore] success", "requisite auth_err", "required success"), true, "0 2"},
		"a jump past the end":                   {authRules("required success", "[success=2 default=ignore] success", "required success"), false, "0 1"},
		"a jump to the end":                     {authRules("required success", "[success=1 default=ignore] success", "required auth_err"), true, "0 1"},
		"a jump does not undo a failure":        {authRules("required auth_err", "[success=1 default=ignore] success", "required success", "required success"), false, "0 1 3"},
		"a jump over a substack":                {authRules("[success=1 default=ignore] success", "required auth_err@a", "required auth_err@a", "required success"), true, "0 3"},
		"a jump in a substack":                  {authRules("[success=1 default=bad] success@a", "required auth_err@a", "required success@a", "required success"), true, "0 2 3"},
		"done in a substack ends it only":       {authRules("sufficient success@a", "required auth_err@a", "required success"), true, "0 2"},
		"die in a substack ends it only":        {authRules("requisite auth_err@a", "required success@a", "required success"), false, "0 2"},
		"reset":                                 {authRules("required auth_err", "[default=reset] success", "required success"), true, "0 1 2"},
		"reset in a substack keeps the failure": {authRules("required auth_err", "[default=reset] success@a", "required success"), false, "0 1 2"},
		"an accepted failure is no success":     {authRules("[auth_err=ok] auth_err"), false, "0"},
		"ignore of a bracket":                   {authRules("[ignore=bad default=ok] ignore", "required success"), false, "0 1"},
		"no default":                            {authRules("[success=ok] auth_err", "required success"), false, "0 1"},
		"an unknown action":                     {authRules("[default=what] success", "required success"), false, "0 1"},
	} {
		ok, ran := evaluate(tc.rules, "auth", func(i int) string { return tc.rules[i].Module })
		var got []string
		for i := range tc.rules {
			if ran[i] {
				got = append(got, string(rune('0'+i)))
			}
		}
		if ok != tc.ok || strings.Join(got, " ") != tc.ran {
			t.Errorf("%s: %v, ran %v; want %v, ran %s", name, ok, got, tc.ok, tc.ran)
		}
	}
}

// What pam_succeed_if and the like can give for an account that a person
// logs in with, and for su to root by such an account.
func TestPAMConditions(t *testing.T) {
	t.Parallel()
	login := pamLogin{service: "login", user: regularAccount, caller: regularAccount}
	su := pamLogin{service: "su", user: pamAccount{name: "root", member: func(g string) (bool, bool) { return g == "root", true }}, caller: regularAccount}
	const yes, no, either = "success", "auth_err", "success auth_err"
	for _, tc := range []struct {
		login        pamLogin
		module, args string
		want         string
	}{
		{login, "pam_succeed_if.so", "uid >= 1000 quiet_success", yes},
		{login, "pam_succeed_if.so", "quiet uid < 1000", no},
		{login, "pam_succeed_if.so", "uid ge 500", yes},
		{login, "pam_succeed_if.so", "uid <= 1000", either},
		{login, "pam_succeed_if.so", "uid gt 1000", either},
		{login, "pam_succeed_if.so", "uid lt 1000", no},
		{login, "pam_succeed_if.so", "uid eq 0", no},
		{login, "pam_succeed_if.so", "uid ne 0", yes},
		{login, "pam_succeed_if.so", "uid eq 1001", either},
		{login, "pam_succeed_if.so", "uid in 0:1:2", no},
		{login, "pam_succeed_if.so", "uid notin 0:1001", either},
		{login, "pam_succeed_if.so", "uid >= many", either},
		{login, "pam_succeed_if.so", "user = root", no},
		{login, "pam_succeed_if.so", "user != root", yes},
		{login, "pam_succeed_if.so", "user != backup", either},
		{login, "pam_succeed_if.so", "user in root:backup", either},
		{login, "pam_succeed_if.so", "user ingroup admins", either},
		{login, "pam_succeed_if.so", "shell = /bin/sh", either},
		{login, "pam_succeed_if.so", "gid eq 100", either},
		{login, "pam_succeed_if.so", "service = login", yes},
		{login, "pam_succeed_if.so", "service notin crond:login", no},
		{login, "pam_succeed_if.so", "user != root uid < 1000", no},
		{login, "pam_succeed_if.so", "user != root user != backup", either},
		{login, "pam_succeed_if.so", "uid >=", "service_err"},
		{login, "pam_succeed_if.so", "ruser = eve", either},
		{su, "pam_succeed_if.so", "uid = 0", yes},
		{su, "pam_succeed_if.so", "uid eq 0 use_uid", no},
		{su, "pam_succeed_if.so", "user = root", yes},
		{su, "pam_succeed_if.so", "user ingroup root", yes},
		{su, "pam_succeed_if.so", "user ingroup wheel:root", either}, // one name before Linux-PAM 1.4
		{su, "pam_succeed_if.so", "user notingroup wheel:root", either},
		{su, "pam_succeed_if.so", "user notingroup wheel:admins", yes},
		{su, "pam_succeed_if.so", "ruser = root", no},
		{su, "pam_succeed_if.so", "ruser != oracle", either},
		{su, "pam_usertype.so", "isregular", no},
		{su, "pam_usertype.so", "use_uid isregular", yes},
		{su, "pam_usertype.so", "isregular issystem", either},
		{login, "pam_usertype.so", "issystem", no},
		{login, "pam_listfile.so", "item=user sense=deny file=/x", "success auth_err ignore"},
		{login, "pam_access.so", "", "success perm_denied"},
	} {
		got, ok := tc.login.condition(PAMRule{Module: tc.module, Args: strings.Fields(tc.args)})
		if !ok || strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %s %s = %v, want %s", tc.login.service, tc.module, tc.args, got, tc.want)
		}
	}
	if _, ok := login.condition(PAMRule{Module: "pam_exec.so"}); ok {
		t.Error("pam_exec tests nothing that vmsctl knows")
	}
}

// Every combination of undecided results is tried once, and a stack with too
// many is given up.
func TestPAMCases(t *testing.T) {
	t.Parallel()
	rules := authRules("[success=1 default=ignore] a", "required b", "required c")
	options := func(i int) []string { return [][]string{eitherWay, eitherWay, passed}[i] }
	var seen []string
	r := &pamReader{ctx: t.Context()}
	if !r.eachCase(rules, options, func(c *pamCase) {
		ok, _ := evaluate(rules, "auth", c.result)
		names, _ := c.decidedBy(rules, pamLogin{})
		seen = append(seen, names+map[bool]string{true: " ok", false: " denied"}[ok])
	}) {
		t.Error("not every case was tried")
	}
	if want := []string{"a at  succeeds ok", "a at  fails ok", "a at  fails and b at  fails denied"}; !slices.Equal(seen, want) {
		t.Errorf("cases %q, want %q", seen, want)
	}

	var many []PAMRule
	for range 40 {
		many = append(many, authRules("optional a")...)
	}
	n := 0
	if r.eachCase(many, func(int) []string { return eitherWay }, func(c *pamCase) { n++; evaluate(many, "auth", c.result) }) || n != maxPAMSteps/41 {
		t.Errorf("%d cases of 2^40", n)
	}
}
