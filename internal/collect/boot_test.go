package collect

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	kernelEntry = "/boot/loader/entries/4c4c4544004b3610805ac3c04f4b3532-5.14.0-741.38.1.el9_9.x86_64.conf"
	rescueEntry = "/boot/loader/entries/4c4c4544004b3610805ac3c04f4b3532-0-rescue.conf"
	stockLine   = "ro crashkernel=1G-4G:192M,4G-64G:256M,64G-:512M resume=/dev/mapper/rl-swap rd.lvm.lv=rl/root rd.lvm.lv=rl/swap rhgb quiet"
)

// kernelHost is a Rocky Linux 9 (testdata/kernel): the boot entries that kernel-install and grub2-mkconfig wrote, with those of a rescue kernel, and the
// packages' files. A change is the new content of a file; one that begins with a NUL is the target of a link, and "\x00" takes the file away.
func kernelHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "kernel/rocky-9")
	files["/dev/null"] = ""
	files["/proc/cmdline"] = "BOOT_IMAGE=(hd0,gpt2)/vmlinuz-5.14.0-741.38.1.el9_9.x86_64 root=/dev/mapper/rl-root " + stockLine + "\n"
	files["/proc/cpuinfo"] = "processor\t: 0\nflags\t\t: fpu vme pae nx lm\nprocessor\t: 1\nflags\t\t: fpu vme pae nx lm\n"
	files["/proc/modules"] = "xfs 2129920 2 - Live 0x0000000000000000\nlibcrc32c 12288 1 xfs, Live 0x0000000000000000\n"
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

func collectOf[T any](t testing.TB, c engine.Collector, m *hostfs.MemFS, live bool) (*T, engine.Facts) {
	t.Helper()
	f, err := c.Collect(context.Background(), hostfs.NewTestHost(m, nil, live))
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*T), f
}

// said is a value of the facts with its source, or "?" and the reasons when it is not known.
func said(f engine.Facts, field, key string, values map[string]facts.Setting) string {
	s, ok := values[key]
	if unknown := slices.Contains(f.Unknown, field+"."+key) || slices.Contains(f.Unknown, field); unknown {
		return "? " + strings.Join(f.Skipped, "; ")
	}
	if !ok {
		return "neither known nor unknown"
	}
	return s.Value + " | " + s.Source
}

// withArgs is the fixture after grubby --update-kernel=ALL --args=..., on the next boot.
func withArgs(t testing.TB, args string) map[string]string {
	files := loadTree(t, "kernel/rocky-9")
	out := map[string]string{"/proc/cmdline": "root=/dev/mapper/rl-root " + stockLine + " " + args + "\n"}
	for _, file := range []string{kernelEntry, rescueEntry} {
		out[file] = strings.Replace(files[file], "rhgb quiet", "rhgb quiet "+args, 1)
	}
	out["/etc/kernel/cmdline"] = strings.TrimSpace(files["/etc/kernel/cmdline"]) + " " + args + "\n"
	out["/etc/default/grub"] = strings.Replace(files["/etc/default/grub"], `rhgb quiet"`, `rhgb quiet `+args+`"`, 1)
	return out
}

func TestBootOfRocky9(t *testing.T) {
	t.Parallel()
	b, f := collectOf[Boot](t, bootCollector{}, kernelHost(t, nil), true)
	if len(f.Unknown) != 0 || len(f.Skipped) != 0 {
		t.Errorf("unknown %v, skipped %v", f.Unknown, f.Skipped)
	}
	if got, want := said(f, "arguments", "audit", b.Arguments), "not set | /proc/cmdline, /boot/loader/entries/*-0-rescue.conf:5, /boot/loader/entries/*-5.14.0-741.38.1.el9_9.x86_64.conf:5 and 1 more"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got, want := said(f, "grub_defaults", "audit", b.GrubDefaults), "not set | /etc/default/grub:6"; got != want {
		t.Errorf("got %s", got)
	}
	if got := said(f, "processor", "nx", b.Processor); got != "yes | /proc/cpuinfo" {
		t.Errorf("got %s", got)
	}

	b, f = collectOf[Boot](t, bootCollector{}, kernelHost(t, withArgs(t, "audit=1 vsyscall=none")), true)
	for _, name := range []string{"audit 1", "vsyscall none"} {
		name, want, _ := strings.Cut(name, " ")
		if b.Arguments[name].Value != want || b.GrubDefaults[name].Value != want {
			t.Errorf("%s: %+v, %+v", name, b.Arguments[name], b.GrubDefaults[name])
		}
	}
	if data, err := json.Marshal(f.Value); err != nil || strings.Contains(string(data), "4c4c4544") {
		t.Errorf("the ID of the machine is in the facts: %s, %v", data, err)
	}
}

func TestBootArguments(t *testing.T) {
	t.Parallel()
	entry := func(options string) string { return "title x\nlinux /vmlinuz\n" + options + "\n" }
	fixed := withArgs(t, "audit=1")
	kernelopts := loadTree(t, "kernel/rocky-9")["/boot/grub2/grub.cfg"]
	const custom = "/boot/grub2/custom.cfg"
	tests := []struct {
		name    string
		live    bool
		changes map[string]string
		arg     string
		want    string // the start of what is said; of the defaults with a "defaults: " before it
	}{
		{"fixed", true, nil, "audit", "1 | /proc/cmdline, "},
		{"a mounted root has no running kernel", false, map[string]string{"/proc/cmdline": "quiet"}, "audit", "1 | /boot/loader/entries/*-0-rescue.conf:5, "},
		{"before the reboot", true, map[string]string{"/proc/cmdline": "quiet"}, "audit", "not set and 1 | not set in /proc/cmdline; 1 in /boot/loader/entries/"},
		{"one entry lacks it", true, map[string]string{rescueEntry: entry("options quiet")}, "audit", "1 and not set | 1 in /proc/cmdline"},
		{"the last one counts", true, map[string]string{"/proc/cmdline": "audit=1 audit=0"}, "audit", "0 and 1 | "},
		{"after --, for the first process", true, map[string]string{"/proc/cmdline": "quiet -- audit=1"}, "audit", "not set and 1 | "},
		{"in quotes, part of another", true, map[string]string{"/proc/cmdline": `dyndbg="file x audit=1 +p" quiet`}, "audit", "not set and 1 | "},
		{"in quotes that do not end", true, map[string]string{"/proc/cmdline": `dyndbg="file x audit=1`}, "audit", "not set and 1 | "},
		{"in quotes as a whole", true, map[string]string{"/proc/cmdline": `"audit=1"`}, "audit", "1 | "},
		{"another name with it", true, map[string]string{"/proc/cmdline": `noaudit=1 xaudit=1 audit.x=1`}, "audit", "not set and 1 | "},
		{"without a value", true, map[string]string{"/proc/cmdline": `audit`}, "audit", "no value and 1 | "},
		{"a dash in the name", true, map[string]string{"/proc/cmdline": `audit-backlog-limit=8192`}, "audit_backlog_limit", "8192 and not set | "},
		{"an entry without options", true, map[string]string{rescueEntry: "title x\nlinux /vmlinuz\n"}, "audit", "1 and not set | "},
		{"an entry without options, which gets those of grubenv", true, map[string]string{rescueEntry: "title x\nlinux /vmlinuz\n", "/boot/grub2/grubenv": "default_kernelopts=quiet audit=0\n"}, "audit", "1 and 0 | "},
		{"arguments after the kernel", true, map[string]string{rescueEntry: "linux /vmlinuz audit=0\noptions quiet\n"}, "audit", "1 and 0 | "},
		{"arguments after the kernel, and options that count more", true, map[string]string{rescueEntry: "linux /vmlinuz audit=0 quiet\noptions audit=1\n"}, "audit", "1 | "},
		{"arguments after the kernel without options", true, map[string]string{rescueEntry: "linux /vmlinuz audit=1\n"}, "audit", "1 | "},
		{"an empty line before the options", true, map[string]string{rescueEntry: "linux /vmlinuz\n\noptions audit=1\n"}, "audit", "? /boot/loader/entries/*-0-rescue.conf:2: GRUB and grubby do not"},
		{"a key without a value before the options", true, map[string]string{rescueEntry: "linux /vmlinuz\nversion \noptions audit=1\n"}, "audit", "? /boot/loader/entries/*-0-rescue.conf:2: "},
		{"options without a value", true, map[string]string{rescueEntry: "linux /vmlinuz\noptions\n"}, "audit", "? /boot/loader/entries/*-0-rescue.conf:2: "},
		{"a tab after options", true, map[string]string{rescueEntry: entry("options\troot=x audit=1")}, "audit", "? /boot/loader/entries/*-0-rescue.conf:3: "},
		{"a tab in a line without spaces", true, map[string]string{rescueEntry: "linux\t/vmlinuz\n # x\n\toptions\taudit=1\n\n"}, "audit", "1 | "},
		{"line ends of Windows", true, map[string]string{rescueEntry: "linux /vmlinuz\r\noptions audit=1\r\n"}, "audit", "1 | "},
		{"an entry of a program", true, map[string]string{rescueEntry: "title x\nefi /shell.efi\n"}, "audit", "1 | "},
		{"two lines of options that agree", true, map[string]string{rescueEntry: entry("options audit=1\noptions quiet")}, "audit", "1 | "},
		{"two lines of options", true, map[string]string{rescueEntry: entry("options quiet\noptions audit=1")}, "audit", "? /boot/loader/entries/*-0-rescue.conf:3: "},
		{"the new kernel lacks it", true, map[string]string{"/etc/kernel/cmdline": "quiet"}, "audit", "1 and not set | "},
		{"the new kernel by the package", true, map[string]string{"/etc/kernel/cmdline": "\x00", "/usr/lib/kernel/cmdline": "quiet"}, "audit", "1 and not set | "},
		{"no file for new kernels", true, map[string]string{"/etc/kernel/cmdline": "\x00"}, "audit", "1 | "},

		{"kernelopts of grub.cfg", true, map[string]string{rescueEntry: entry("options $kernelopts audit=1")}, "audit", "1 | "},
		{"kernelopts lacks it", true, map[string]string{rescueEntry: entry("options $kernelopts")}, "audit", "1 and not set | "},
		{"kernelopts of grubenv is first", true, map[string]string{
			rescueEntry: entry("options $kernelopts"), "/boot/grub2/grubenv": "# GRUB Environment Block\nkernelopts=quiet audit=1\n####",
		}, "audit", "1 | "},
		{"kernelopts of grubenv lacks it", true, map[string]string{
			rescueEntry: entry("options ${kernelopts}"), "/boot/grub2/grubenv": "# GRUB Environment Block\nkernelopts=quiet\n####",
			"/boot/grub2/grub.cfg": strings.Replace(kernelopts, `rhgb quiet "`, `audit=1"`, 1),
		}, "audit", "1 and not set | "},
		{"kernelopts that is nowhere", true, map[string]string{rescueEntry: entry("options $kernelopts"), "/boot/grub2/grub.cfg": ""}, "audit", "? /boot/loader/entries/*-0-rescue.conf:3: what a variable of GRUB"},
		{"tuned", true, map[string]string{rescueEntry: entry("options audit=1 $tuned_params")}, "audit", "1 | "},
		{"tuned turns it off", true, map[string]string{
			rescueEntry: entry("options audit=1 $tuned_params"), "/boot/grub2/grub.cfg": "set tuned_params=\"audit=0\"\n",
		}, "audit", "1 and 0 | "},
		{"tuned in two ways", true, map[string]string{
			rescueEntry: entry("options audit=1 $tuned_params"), "/boot/grub2/grub.cfg": "set tuned_params=\"audit=0\"\n",
			"/boot/grub2/grubenv": "tuned_params=quiet\n",
		}, "audit", "? "},
		{"a variable that names itself", true, map[string]string{rescueEntry: entry("options $x"), "/boot/grub2/grubenv": "x=$x $x\n"}, "audit", "? "},

		{"an entry in grub.cfg", true, map[string]string{custom: "menuentry 'x' {\n\tlinux /vmlinuz quiet\n}\n"}, "audit", "1 and not set | "},
		{"one that has it", true, map[string]string{custom: "menuentry 'x' {\n\tlinuxefi /vmlinuz audit=1\n}\n"}, "audit", "1 | "},
		{"one without arguments", true, map[string]string{custom: "menuentry 'x' {\n\tlinux /vmlinuz\n}\n"}, "audit", "1 and not set | "},
		{"an entry in one line", true, map[string]string{custom: "menuentry 'x' { linux /vmlinuz noexec=off; initrd /x; }\n"}, "noexec", "not set and off | "},
		{"an entry over two lines", true, map[string]string{custom: "menuentry 'x' {\n\tlinux /vmlinuz \\\n  noexec=off\n}\n"}, "noexec", "not set and off | not set in /proc/cmdline, "},
		{"a condition in grub.cfg", true, map[string]string{custom: "if true; then linux /vmlinuz quiet\nfi\n"}, "audit", "1 and not set | "},
		{"an argument in a comment", true, map[string]string{custom: "menuentry x {\n linux /v quiet # audit=1\n}\n"}, "audit", "1 and not set | "},
		{"an argument in a comment of the options", true, map[string]string{rescueEntry: entry("options quiet # audit=1")}, "audit", "1 and not set | "},
		{"a # in a word", true, map[string]string{rescueEntry: entry("options a#b audit=1")}, "audit", "1 | "},
		{"an argument of the next command", true, map[string]string{custom: "menuentry x {\n linux /v quiet; echo audit=1\n}\n"}, "audit", "1 and not set | "},
		{"an entry in a comment", true, map[string]string{custom: "#menuentry x { linux /v quiet; }\n# linux /v quiet \\\n"}, "audit", "1 | "},
		{"an entry after a comment that ends in a backslash", true, map[string]string{custom: "# x \\\nlinux /v quiet\n"}, "audit", "1 and not set | "},
		{"a variable without set", true, map[string]string{rescueEntry: entry("options audit=1 $tuned_params"), custom: "tuned_params=\"audit=0\"\n"}, "audit", "1 and 0 | "},
		{"a variable in a condition", true, map[string]string{rescueEntry: entry("options audit=1 $tuned_params"), custom: "if true; then set tuned_params=\"audit=0\"; fi\n"}, "audit", "1 and 0 | "},
		{"a variable that a command sets", true, map[string]string{rescueEntry: entry("options audit=1 $x"), custom: "regexp --set=1:x '(.*)' $y\n"}, "audit", "? "},
		{"single quotes that the kernel gets", true, map[string]string{"/proc/cmdline": "'audit=1'"}, "audit", "not set and 1 | "},
		{"single quotes that GRUB takes away", true, map[string]string{rescueEntry: entry("options 'audit=1' x='a audit=0'")}, "audit", "1 | "},
		{"a title with linux in it", true, map[string]string{custom: "menuentry 'my linux box' {\n\tchainloader /x\n}\n"}, "audit", "1 | "},
		{"a variable with two values", true, map[string]string{rescueEntry: entry("options $x"), custom: "set x=audit=1\nset x=quiet\n"}, "audit", "? "},
		{"two values that agree", true, map[string]string{rescueEntry: entry("options $x"), custom: "set x=\"audit=1 a\"\nset x=\"audit=1 b\"\n"}, "audit", "1 | "},
		{"two variables with two values", true, map[string]string{rescueEntry: entry("options $x $y"), custom: "set x=audit=1\nset x=quiet\nset y=quiet\nset y=audit=1\n"}, "audit", "? "},
		{"kernelopts with two values", true, map[string]string{rescueEntry: entry("options $kernelopts audit=1"), custom: "set kernelopts=quiet\n"}, "audit", "1 | "},
		{"another system on the disks", true, map[string]string{
			custom: "### BEGIN /etc/grub.d/30_os-prober ###\n\tlinux /vmlinuz quiet\n### END /etc/grub.d/30_os-prober ###\n",
		}, "audit", "1 | "},
		{"after the other systems", true, map[string]string{
			custom: "### BEGIN /etc/grub.d/30_os-prober ###\n### END /etc/grub.d/30_os-prober ###\n\tlinux /vmlinuz quiet\n",
		}, "audit", "1 and not set | "},
		{"a grub.cfg on the EFI partition", true, map[string]string{"/boot/efi/EFI/rocky/grub.cfg": "linux /vmlinuz quiet\n"}, "audit", "1 and not set | "},
		{"a unified kernel image", true, map[string]string{"/boot/efi/EFI/Linux/4c4c4544004b3610805ac3c04f4b3532-5.14.efi": "MZ"}, "audit", "? /boot/efi/EFI/Linux/*-5.14.efi is a unified kernel image"},
		{"a variable that grows", true, map[string]string{rescueEntry: entry("options " + strings.Repeat("$x", 100_000)), "/boot/grub2/grubenv": "x=" + strings.Repeat("a", 500_000) + "\n"}, "audit", "? "},
		{"no entries", true, map[string]string{kernelEntry: "\x00", rescueEntry: "\x00"}, "audit", "? no entry of a boot menu"},

		{"pti", true, map[string]string{"/proc/cmdline": "pti=on"}, "pti", "on and not set | "},
		{"pti that is off again", true, map[string]string{"/proc/cmdline": "pti=on nopti"}, "pti", "on with nopti or mitigations=off and not set | "},
		{"mitigations", true, map[string]string{"/proc/cmdline": "mitigations=off,nosmt pti=on"}, "pti", "on with nopti or mitigations=off and not set | "},
		{"confirm_spawn for the initramfs", true, map[string]string{"/proc/cmdline": "rd.systemd.confirm_spawn"}, "systemd.confirm_spawn", "no value and not set | "},
		{"confirm-spawn after --", true, map[string]string{"/proc/cmdline": "-- systemd.confirm-spawn=yes"}, "systemd.confirm_spawn", "yes and not set | "},
		{"a value that is not shown", true, map[string]string{"/proc/cmdline": "audit=p@ss"}, "audit", facts.Invalid("a value that is not shown") + " and 1 | "},

		{"grub defaults", true, nil, "audit", "defaults: 1 | /etc/default/grub:6"},
		{"no file", true, map[string]string{grubDefaults: "\x00"}, "audit", "defaults: not set | there is no /etc/default/grub"},
		{"a comment", true, map[string]string{grubDefaults: "#GRUB_CMDLINE_LINUX=\"audit=1\"\n"}, "audit", "defaults: not set | /etc/default/grub without GRUB_CMDLINE_LINUX"},
		{"in the second variable", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=quiet\nGRUB_CMDLINE_LINUX_DEFAULT='audit=1' # x\n"}, "audit", "defaults: 1 | /etc/default/grub:1, /etc/default/grub:2"},
		{"the second variable takes it back", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=audit=1\nGRUB_CMDLINE_LINUX_DEFAULT=audit=0\n"}, "audit", "defaults: 0 | "},
		{"a later line", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"audit=1\"\nGRUB_CMDLINE_LINUX=\"quiet\"\n"}, "audit", "defaults: not set | /etc/default/grub:2"},
		{"added", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"quiet\"\nGRUB_CMDLINE_LINUX+=\" audit=1\"\n"}, "audit", "defaults: 1 | "},
		{"by itself", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"audit=1\"\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX quiet\"\n"}, "audit", "defaults: 1 | "},
		{"over two lines", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"quiet \\\naudit=1\"\n"}, "audit", "defaults: 1 | /etc/default/grub:1"},
		{"tuned's line", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"audit=1\"\nGRUB_CMDLINE_LINUX_DEFAULT=\"${GRUB_CMDLINE_LINUX_DEFAULT:+$GRUB_CMDLINE_LINUX_DEFAULT }\\$tuned_params\"\n"}, "audit", "defaults: 1 | "},
		{"a command", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"$(cat /x) audit=1\"\n"}, "audit", "defaults: ? /etc/default/grub:1: this line does more than vmsctl follows"},
		{"a variable that a command sets", true, map[string]string{grubDefaults: "X=\"$(cat /x)\"\nGRUB_CMDLINE_LINUX=\"audit=1 $X\"\n"}, "audit", "defaults: ? /etc/default/grub:2: "},
		{"a value that grows", true, map[string]string{grubDefaults: "A=aaaaaaaa\n" + strings.Repeat("A=\"$A$A\"\n", 100)}, "audit", "defaults: ? /etc/default/grub:"},
		{"a value of many lines", true, map[string]string{grubDefaults: "A='" + strings.Repeat("\n", 500_000)}, "audit", "defaults: ? /etc/default/grub:1: "},
		{"a condition", true, map[string]string{grubDefaults: "if true; then\nGRUB_CMDLINE_LINUX=\"audit=1\"\nfi\n"}, "audit", "defaults: ? /etc/default/grub:1: "},
		{"two commands", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"audit=1\"; GRUB_CMDLINE_LINUX=\n"}, "audit", "defaults: ? /etc/default/grub:1: "},
		{"an environment for a command", true, map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"audit=1\" true\n"}, "audit", "defaults: ? "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changes := maps.Clone(fixed)
			if tt.arg != "audit" {
				changes = map[string]string{}
			}
			maps.Copy(changes, tt.changes)
			b, f := collectOf[Boot](t, bootCollector{}, kernelHost(t, changes), tt.live)
			got := said(f, "arguments", tt.arg, b.Arguments)
			want, defaults := strings.CutPrefix(tt.want, "defaults: ")
			if defaults {
				got = said(f, "grub_defaults", tt.arg, b.GrubDefaults)
			}
			if !strings.HasPrefix(got, want) {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// What cannot be read is never "not set", and what it is about is not known.
func TestBootThatCannotBeRead(t *testing.T) {
	t.Parallel()
	for _, file := range []string{
		"/proc/cmdline", "/boot/loader/entries", kernelEntry, "/boot/grub2/grub.cfg", "/boot/grub2/grubenv", "/etc/kernel/cmdline", "/boot/efi/EFI/Linux", "/boot/efi/EFI",
	} {
		b, f := collectOf[Boot](t, bootCollector{}, kernelHost(t, nil).SetError(file, fs.ErrPermission), true)
		if got := said(f, "arguments", "noexec", b.Arguments); !strings.HasPrefix(got, "? ") || strings.Contains(got, "4c4c4544") {
			t.Errorf("%s: %s", file, got)
		}
		if got := said(f, "grub_defaults", "audit", b.GrubDefaults); got != "not set | /etc/default/grub:6" {
			t.Errorf("%s: %s", file, got)
		}
	}
	b, f := collectOf[Boot](t, bootCollector{}, kernelHost(t, nil).SetError(grubDefaults, fs.ErrPermission), true)
	if got := said(f, "grub_defaults", "audit", b.GrubDefaults); !strings.HasPrefix(got, "? ") || strings.HasPrefix(said(f, "arguments", "audit", b.Arguments), "?") {
		t.Errorf("%s", got)
	}
}

func TestBootProcessor(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ cpuinfo, want string }{
		{"processor\t: 0\nflags\t\t: fpu nx\nprocessor\t: 1\nflags\t\t: fpu nxx\n", "no | /proc/cpuinfo: 1 of 2 processors have no flag nx"},
		{"processor\t: 0\nBogoMIPS\t: 48.00\nFeatures\t: fp asimd\n", "yes | /proc/cpuinfo has no flags of x86 processors"},
		{"", "? /proc/cpuinfo is empty"},
	} {
		b, f := collectOf[Boot](t, bootCollector{}, kernelHost(t, map[string]string{"/proc/cpuinfo": tt.cpuinfo}), true)
		if got := said(f, "processor", "nx", b.Processor); got != tt.want {
			t.Errorf("got %s, want %s", got, tt.want)
		}
	}
	b, f := collectOf[Boot](t, bootCollector{}, kernelHost(t, map[string]string{kernelEntry: "\x00", rescueEntry: "\x00"}), false)
	if len(f.Skipped) != 2 || !strings.HasPrefix(f.Skipped[0], "no entry of a boot menu") {
		t.Errorf("the reason about the arguments is not the first: %q", f.Skipped)
	}
	if got := said(f, "processor", "nx", b.Processor); !strings.HasPrefix(got, "? ") {
		t.Errorf("a mounted root: %s", got)
	}
}

// Arguments can hold secrets, such as the password of an iSCSI disk, and grub.cfg the hash of one.
func TestBootHasNoSecrets(t *testing.T) {
	t.Parallel()
	const secret = "hunter2"
	line := "rd.iscsi.password=" + secret + " netroot=iscsi:u:" + secret + "@h audit=" + secret + "! pti=" + secret + "@ $" + secret + "\n"
	for _, live := range []bool{true, false} {
		_, f := collectOf[Boot](t, bootCollector{}, kernelHost(t, map[string]string{
			"/proc/cmdline":          line,
			kernelEntry:              "linux /v\noptions " + line,
			"/etc/kernel/cmdline":    line,
			"/boot/grub2/grub.cfg":   "password_pbkdf2 root " + secret + "\nset x=" + secret + "\nlinux /v " + line,
			"/boot/grub2/grubenv":    "x=" + secret + "\n",
			grubDefaults:             "X=" + secret + "\nGRUB_CMDLINE_LINUX='" + strings.TrimSpace(line) + "'\n",
			"/boot/grub2/custom.cfg": "linux /v $kernelopts " + line,
		}), live)
		data, err := json.Marshal(f)
		if err != nil || strings.Contains(string(data), secret) {
			t.Errorf("%s %v", data, err)
		}
	}
}

func TestBootOfImage(t *testing.T) {
	t.Parallel()
	h := hostfs.NewTestHost(kernelHost(t, nil), nil, false)
	h.Image = true
	f, err := bootCollector{}.Collect(context.Background(), h)
	if b := f.Value.(*Boot); err != nil || len(b.Arguments)+len(b.GrubDefaults)+len(b.Processor)+len(f.Unknown) != 0 {
		t.Errorf("%+v %v", f, err)
	}
}

func FuzzBootEntry(f *testing.F) {
	f.Add([]byte("linux /v\noptions $kernelopts audit=1 ${x}\noptions -- \"a b\n"))
	fuzzCollector(f, bootCollector{}, kernelEntry, "kernel/rocky-9")
}

func FuzzBootGrubConfig(f *testing.F) {
	f.Add([]byte("set kernelopts=\"$kernelopts $kernelopts $kernelopts\"\nlinux /v $kernelopts\n"))
	fuzzCollector(f, bootCollector{}, "/boot/grub2/grub.cfg", "kernel/rocky-9")
}

func FuzzBootGrubDefaults(f *testing.F) {
	f.Add([]byte("A=\"x${A:+$A }\"\\\n'\nGRUB_CMDLINE_LINUX+=\"$A `x`\"\n"))
	fuzzCollector(f, bootCollector{}, grubDefaults, "kernel/rocky-9")
}
