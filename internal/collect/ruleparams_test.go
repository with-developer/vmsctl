package collect

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/profiles"
	builtin "github.com/with-developer/vmsctl/rules"
)

// The names that a check takes from the profile (one_of in the rule file) are those that the facts have, or a part of them that says what
// is left out and why: a name that is in no fact would be found nowhere, and pass in a check that lists what violates it.
func TestTheNamesThatAProfileCanGiveAreThoseOfTheFacts(t *testing.T) {
	t.Parallel()
	c, err := engine.Load(builtin.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	names := func(check, param string) []string {
		t.Helper()
		got := c.Checks[check].Params[param].OneOf
		if len(got) == 0 || !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) {
			t.Errorf("%s: %s is not a sorted list of different names: %v", check, param, got)
		}
		return got
	}

	t.Run("sysctl", func(t *testing.T) {
		if got, want := names("sysctl.parameter", "name"), slices.Sorted(slices.Values(sysctlKeys)); !slices.Equal(got, want) {
			t.Errorf("the rule has %v, the collector reads %v", got, want)
		}
	})

	t.Run("pwquality", func(t *testing.T) {
		want := slices.DeleteFunc(slices.Sorted(slices.Values(pwqualityOptions)), func(o string) bool {
			return o == "badwords" || o == "dictpath" // words that nobody may use, and a path: not numbers
		})
		if got := names("accounts.pwquality-file-setting", "setting"); !slices.Equal(got, want) {
			t.Errorf("the rule has %v, want %v", got, want)
		}
	})

	t.Run("sshd", func(t *testing.T) {
		got := names("ssh.setting", "setting")
		for _, other := range [][]string{names("ssh.setting", "setting_2"), names("ssh.match-setting", "setting"), names("ssh.match-setting", "setting_2")} {
			if !slices.Equal(got, other) {
				t.Errorf("the lists differ: %v and %v", got, other)
			}
		}
		// The value would be evidence, and these can have a password in it.
		secret := []string{"authorizedkeyscommand", "authorizedprincipalscommand", "forcecommand", "setenv", "subsystem"}
		// What several lines add up to, of which the facts have the first when sshd -T does not run, and what no baseline asks for.
		left := []string{"persourcepenalties", "rdomain", "securitykeyprovider", "sshdauthpath", "sshdsessionpath", "versionaddendum"}
		for _, k := range got {
			if k != strings.ToLower(k) || slices.Contains(secret, k) || slices.Contains(left, k) {
				t.Errorf("%s is in the list", k)
			}
			if now, ok := sshdAliases[k]; ok {
				t.Errorf("%s is the old name of %s, which no fact has", k, now)
			}
		}
		files, err := filepath.Glob("testdata/sshd/*.sshd-T.txt")
		if err != nil || len(files) == 0 {
			t.Fatal(files, err)
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for line := range strings.Lines(string(data)) {
				k, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(line)), " ")
				if now, ok := sshdAliases[k]; ok {
					k = now
				}
				if k != "" && !slices.Contains(got, k) && !slices.Contains(secret, k) && !slices.Contains(left, k) {
					t.Errorf("%s: sshd has %s, which is neither in the list nor left out on purpose", f, k)
				}
			}
		}
	})
}
