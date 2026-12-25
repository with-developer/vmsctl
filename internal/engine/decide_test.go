package engine_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/collect"
	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// failingCases calls f with the result of every rule test of the built-in checks that wants an expect check to fail.
func failingCases(t *testing.T, f func(id, name string, c engine.CheckResult)) {
	t.Helper()
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.FailingCases(t.Context(), f); err != nil {
		t.Fatal(err)
	}
}

// Every built-in expect check that fails has a value that decided right after its failure sentence (or first, without one).
func TestDecisiveEvidenceIsShown(t *testing.T) {
	// The setting that these want and do not find is only tested with "in" or has(), and is no evidence.
	noEvidence := []string{"accounts.password-history / root may reuse passwords", "accounts.password-quality-root / not enforced"}
	ran := 0
	failingCases(t, func(id, name string, c engine.CheckResult) {
		ran++
		ev := c.DecisiveFirst()
		if len(ev) != len(c.Evidence) {
			t.Errorf("%s / %s: %d of %d lines", id, name, len(ev), len(c.Evidence))
		}
		if i := slices.IndexFunc(ev, func(e engine.Evidence) bool { return e.Key == "failure" }); i > 0 {
			t.Errorf("%s / %s: the failure sentence is line %d", id, name, i+1)
		}
		first := slices.IndexFunc(ev, engine.Evidence.Decisive)
		if slices.Contains(noEvidence, id+" / "+name) {
			if first >= 0 {
				t.Errorf("%s / %s: has decisive evidence now; take it off the list", id, name)
			}
			return
		}
		if first < 0 || first > 1 {
			t.Errorf("%s / %s: the first decisive value is at %d: %+v", id, name, first, ev)
		}
	})
	if ran < 100 {
		t.Errorf("only %d cases", ran)
	}
}

func TestDecisiveFirst(t *testing.T) {
	want := map[string][]string{ // after the failure sentence, if any
		// Of the firewalls, the one that is nearly on comes first (#715).
		"firewall.enabled / firewalld is enabled and was stopped": {
			`firewall.firewalld.keeps_rules = false`, `services.active["firewalld.service"]: not set`},
		"firewall.enabled / ufw says yes and its unit is masked": {`services.units["ufw.service"].masked = true`},
		// A key that is not there (in), named by a parameter.
		"accounts.lockout-setting / not set, and without a default":          {`pam.lockout.login.settings["audit"]: not set`},
		"accounts.lockout-setting / the SSH server does not use PAM":         {`sshd.config.usepam = "no" (default)`, `sshd.present = true`},
		"accounts.lockout-threshold / preauth only never counts failures":    {`pam.lockout.login.enforced = false`, `pam.lockout.login.why = "no pam_faillock line counts a failed login"`},
		"accounts.lockout-threshold / failures are forgotten after a second": {`pam.lockout.login.module = "pam_faillock.so"`, `pam.lockout.login.settings.fail_interval = "1" (explicit)`},
		"accounts.password-hash-method / pam_unix md5 overrides login.defs":  {`pam.effective.password_hash = "md5" (explicit)`},
		// What leads to the deepest comparison is as good to know as that one.
		"accounts.password-hash-method / YESCRYPT falls back to DES on Ubuntu 22.04": {`os.version_major = 22`, `login_defs.settings.ENCRYPT_METHOD = "YESCRYPT" (explicit)`},
		"audit.path-audited / auditd is masked, so nothing loads the rules":          {`audit.problem = "auditd.service is masked"`},
		"mac.enabled / SELinux is permissive (what Amazon Linux 2023 ships)":         {`mac.selinux.settings["mode"] = "permissive" (explicit)`},
		"firewall.ufw-active / without systemd, its init script is not started":      {`services.sysv["ufw"].enabled = false`, `services.systemd = false`},
	}
	failingCases(t, func(id, name string, c engine.CheckResult) {
		texts, ok := want[id+" / "+name]
		if !ok {
			return
		}
		delete(want, id+" / "+name)
		ev := c.DecisiveFirst()
		if ev[0].Key == "failure" {
			ev = ev[1:]
		}
		for i, text := range texts {
			if ev[i].Text != text {
				t.Errorf("%s / %s: line %d is %q, want %q", id, name, i+1, ev[i].Text, text)
			}
		}

		// The result keeps the order of the keys, and says nothing about what decided: read back, it has the failure sentence first.
		if !slices.IsSortedFunc(c.Evidence, func(a, b engine.Evidence) int { return strings.Compare(a.Key, b.Key) }) {
			t.Errorf("%s / %s: the evidence of the result is not in the order of its keys", id, name)
		}
		doc, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var back engine.CheckResult
		if err := json.Unmarshal(doc, &back); err != nil {
			t.Fatal(err)
		}
		if first := back.DecisiveFirst()[0]; len(ev) < len(c.Evidence) && first.Key != "failure" {
			t.Errorf("%s / %s: read back, the first line is %q", id, name, first.Text)
		}
	})
	for name := range want {
		t.Errorf("no rule test %s", name)
	}
}
