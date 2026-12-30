package cli

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestExplain(t *testing.T) {
	t.Parallel()
	code, out, stderr := run(context.Background(), t, "explain", "U-02")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"U-02  Password policy  [high]", "profile kisa-2026", "accounts.password-max-age", "How to fix it:", "Parameter max_days (default 90, stricter is lower)"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	// A check by its ID and a control by its, in one command; and a control ID in lower case.
	code, out, _ = run(context.Background(), t, "explain", "ssh.permit-root-login", "ES-01")
	if code != ExitOK || !strings.Contains(out, "ssh.permit-root-login  SSH does not allow direct root login  [high]") || !strings.Contains(out, "profile essentials") {
		t.Errorf("exit %d\n%s", code, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if len(line) > 110 {
			t.Errorf("a line of %d characters: %q", len(line), line)
		}
	}
	if code, out, _ = run(context.Background(), t, "explain", "u-18"); code != ExitOK || !strings.Contains(out, "U-18  Ownership") {
		t.Errorf("a control ID in lower case: exit %d\n%s", code, out)
	}
	// One that is not there is said, and does not hide the others.
	code, out, stderr = run(context.Background(), t, "explain", "U-18", "U-999")
	if code != ExitError || !strings.Contains(out, "files.shadow-perms") || !strings.Contains(stderr, "nothing is called U-999") {
		t.Errorf("exit %d\n%s\n%s", code, out, stderr)
	}
	// A near miss is named, and the list is pointed to.
	for id, want := range map[string]string{
		"ssh.permitrootlogin": "did you mean ssh.permit-root-login?",
		"permit-root-login":   " ssh.permit-root-login?",
		"U-02-x":              "vmsctl explain --list shows every ID",
	} {
		if code, _, stderr := run(context.Background(), t, "explain", id); code != ExitError || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit %d, %q, want %q", id, code, stderr, want)
		}
	}
	if code, _, _ = run(context.Background(), t, "explain"); code != ExitError {
		t.Errorf("no arguments: exit %d", code)
	}
}

// What a policy pack says reaches the terminal escaped.
func TestExplainOfAPackIsEscaped(t *testing.T) {
	t.Parallel()
	pack := copyExamplePack(t)
	check := filepath.Join(pack, "rules", "x-acme", "motd-owned-by-root.yaml")
	data, _ := os.ReadFile(check)
	text := regexp.MustCompile(`(?m)^rationale: .*$`).ReplaceAllString(string(data), `rationale: "Run \e[2J and then chmod."`)
	if err := os.WriteFile(check, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := run(context.Background(), t, "explain", "x-acme.motd-owned-by-root", "--pack", pack)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.ContainsAny(out+stderr, "\x1b") || !strings.Contains(out, "then chmod") {
		t.Errorf("out %q", out)
	}
}

// A pack: a control that has the ID of one of a built-in profile, parameters a control sets, prose over several
// lines, text with control characters and wide characters.
func TestExplainPackControlsAndText(t *testing.T) {
	t.Parallel()
	pack := copyExamplePack(t)
	check := filepath.Join(pack, "rules", "x-acme", "motd-owned-by-root.yaml")
	data, _ := os.ReadFile(check)
	text := regexp.MustCompile(`(?m)^description: >-\n  .*$`).ReplaceAllString(string(data),
		"description: |\n  first line\n  second line\n  "+strings.Repeat("한국어 ", 60))
	if err := os.WriteFile(check, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	prof := filepath.Join(pack, "profiles", "x-acme-baseline.yaml")
	pdata, _ := os.ReadFile(prof)
	ptext := strings.Replace(string(pdata), "id: ACME-03", "id: ES-01", 1)
	if err := os.WriteFile(prof, []byte(ptext), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := run(context.Background(), t, "explain", "ES-01", "ACME-02", "--pack", pack)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// ES-01 is in two profiles: both are shown.
	if !strings.Contains(out, "profile essentials") || !strings.Contains(out, "profile x-acme-baseline") {
		t.Errorf("the control of two profiles:\n%s", out)
	}
	// ACME-02 sets max_days 60 for a check whose default is 90.
	if !strings.Contains(out, "Parameter max_days (this control requires 60; the check's default is 90, stricter is lower)") {
		t.Errorf("the parameter of the control:\n%s", out)
	}
	if strings.Contains(out, "?") && strings.Contains(out, "second line?") {
		t.Errorf("line breaks became question marks:\n%s", out)
	}
	code, out, _ = run(context.Background(), t, "explain", "x-acme.motd-owned-by-root", "--pack", pack)
	if code != ExitOK || !strings.Contains(out, "first line second line") || strings.Contains(out, "?") {
		t.Errorf("a block scalar:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if utf8.RuneCountInString(line) > 105 {
			t.Errorf("a line of %d characters: %q", utf8.RuneCountInString(line), line)
		}
	}
	if !strings.Contains(out, "한국어 한국어") {
		t.Errorf("wide characters:\n%s", out)
	}
}

func TestExplainParameterDefaultsOfAPackAreEscaped(t *testing.T) {
	t.Parallel()
	pack := copyExamplePack(t)
	check := filepath.Join(pack, "rules", "x-acme", "motd-owned-by-root.yaml")
	data, _ := os.ReadFile(check)
	text := strings.Replace(string(data), "file:\n", "params:\n  tag: {type: string, default: \"a\\e[2Jb\", description: \"Escape \\e]0;x\\a\"}\nfile:\n", 1)
	if err := os.WriteFile(check, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := run(context.Background(), t, "explain", "x-acme.motd-owned-by-root", "--pack", pack)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if strings.ContainsAny(out, "\x1b\x07") || !strings.Contains(out, "Parameter tag") {
		t.Errorf("a parameter default reached the terminal raw: %q", out)
	}
}

// --lang ko explains in Korean where a rule has Korean text, under Korean headings, and in English where it has none; the default
// is English, a locale-style environment value is read for its language, and an unknown language is refused.
func TestExplainLang(t *testing.T) {
	// Not parallel: it sets environment variables.
	ctx := context.Background()
	_, en, _ := run(ctx, t, "explain", "ssh.permit-root-login")
	if strings.Contains(en, "무엇을 점검하나") || !strings.Contains(en, "What it looks at:") {
		t.Errorf("English by default:\n%s", en)
	}
	code, ko, stderr := run(ctx, t, "explain", "ssh.permit-root-login", "--lang", "ko")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"무엇을 점검하나:", "왜 중요한가:", "조치 방법:", "PermitRootLogin no"} {
		if !strings.Contains(ko, want) {
			t.Errorf("no %q in:\n%s", want, ko)
		}
	}
	if strings.Contains(ko, "Administrators log in") {
		t.Errorf("English guidance where there is Korean:\n%s", ko)
	}
	t.Setenv("VMSCTL_LANG", "ko_KR.UTF-8")
	if _, viaEnv, _ := run(ctx, t, "explain", "ssh.permit-root-login"); !strings.Contains(viaEnv, "조치 방법:") {
		t.Error("VMSCTL_LANG=ko_KR.UTF-8 did not give Korean")
	}
	t.Setenv("VMSCTL_LANG", "")
	if code, _, stderr := run(ctx, t, "explain", "U-02", "--lang", "fr"); code != ExitError || !strings.Contains(stderr, "unknown --lang") {
		t.Errorf("fr: %d %q", code, stderr)
	}
	// A control in Korean has its Korean title; a check without Korean text keeps its English text under the Korean headings.
	_, ctl, _ := run(ctx, t, "explain", "U-02", "--lang", "ko")
	if !strings.Contains(ctl, "비밀번호 정책") || !strings.Contains(ctl, "무엇을 점검하나:") {
		t.Errorf("a control in Korean:\n%s", ctl)
	}
}

// --list prints every control and check with its title, in Korean on request, and takes no ID.
func TestExplainList(t *testing.T) {
	t.Parallel()
	code, out, stderr := run(context.Background(), t, "explain", "--list")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"kisa-2026 (revision ", "U-01", "ES-29", "ssh.permit-root-login", "SSH does not allow direct root login", "\nChecks\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in the list:\n%s", want, out)
		}
	}
	code, out, _ = run(context.Background(), t, "explain", "--list", "--lang", "ko")
	if code != ExitOK || !strings.Contains(out, "리비전") || !strings.Contains(out, "SSH로 root가 직접 로그인할 수 없음") {
		t.Errorf("Korean list: exit %d\n%s", code, out)
	}
	if code, _, stderr = run(context.Background(), t, "explain", "--list", "U-01"); code == ExitOK || !strings.Contains(stderr, "--list takes no ID") {
		t.Errorf("--list with an ID: exit %d, %s", code, stderr)
	}
	if code, _, _ = run(context.Background(), t, "explain"); code == ExitOK {
		t.Error("explain without an ID or --list succeeded")
	}
}

// The parameters that only a profile sets are shown with what they can be, in the check, and with their value in a control.
func TestExplainParametersOfTheProfile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pack := copyExamplePack(t)
	for _, tc := range []struct {
		args       []string
		want, none string
	}{
		{[]string{"sysctl.parameter"}, "Parameter name (set by the profile, required): The kernel parameter", "default )"},
		{[]string{"sysctl.parameter"}, "  One of:\n    fs.protected_hardlinks, ", "default )"},
		{[]string{"accounts.pwquality-file-setting"}, "Parameter max (set by the profile, required without min)", "default )"},
		{[]string{"accounts.pwquality-file-setting"}, "  Must match: -?[0-9]{1,9}\n", "default )"},
		{[]string{"ssh.setting", "--lang", "ko"}, "매개변수 pattern_2 (프로파일이 지정, setting_2와(과) 함께 쓰며 그때는 필수)", "기본값 )"},
		{[]string{"ACME-04", "--pack", pack}, `Parameter name (this control requires "kernel.kexec_load_disabled")`, "One of:"},
	} {
		code, out, stderr := run(ctx, t, append([]string{"explain"}, tc.args...)...)
		if code != ExitOK || !strings.Contains(out, tc.want) || strings.Contains(out, tc.none) {
			t.Errorf("%v: exit %d %s, want %q and no %q:\n%s", tc.args, code, stderr, tc.want, tc.none, out)
		}
	}
}
