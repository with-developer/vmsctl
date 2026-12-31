package collect

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func macOf(t *testing.T, m *hostfs.MemFS) (*MAC, bool, []string) {
	t.Helper()
	got, err := macCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return got.Value.(*MAC), got.Complete, got.Skipped
}

// The /etc/selinux/config that the selinux-policy package of each distribution installs (taken from the packages in a
// container): the mode it starts in differs, and Amazon Linux 2023 ships SELinux in permissive mode.
func TestSelinuxConfigOfRealDistributions(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"rocky-9": "enforcing", "almalinux-9": "enforcing", "centos-7": "enforcing", "amazonlinux-2023": "permissive"} {
		f, complete, skipped := macOf(t, fixtureFS(t, "mac/"+name))
		if !complete {
			t.Fatalf("%s incomplete: %v", name, skipped)
		}
		s := f.Selinux
		if !s.Present || s.Settings["mode"].Value != want || !s.Settings["mode"].Explicit || s.Settings["type"].Value != "targeted" {
			t.Errorf("%s: %+v, want mode %s", name, s, want)
		}
		if !strings.HasPrefix(s.Settings["mode"].Source, "/etc/selinux/config:") {
			t.Errorf("%s source: %q", name, s.Settings["mode"].Source)
		}
	}
}

// A host without the file (Debian, Ubuntu, a container image) has no SELinux: absent, and complete.
func TestNoSelinuxConfig(t *testing.T) {
	t.Parallel()
	f, complete, skipped := macOf(t, hostfs.NewMemFS())
	if !complete || len(skipped) != 0 || f.Selinux.Present || len(f.Selinux.Settings) != 0 {
		t.Errorf("no file: %+v complete %v %v", f.Selinux, complete, skipped)
	}
}

// What selinux_getenforcemode and selinux_getpolicytype of libselinux read, tried on all supported distributions: the same on
// all, but for blanks after the "=", which CentOS 7 and Ubuntu 22.04 do not skip.
func TestSelinuxConfigSyntax(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		text, mode, typ string // the mode is "" when SELinux starts permissive without one, "?" when it depends on the version
	}{
		"the first line counts":            {"SELINUX=permissive\nSELINUX=enforcing\n", "permissive", ""},
		"the first line, enforcing":        {"SELINUX=enforcing\nSELINUX=disabled\n", "enforcing", ""},
		"case":                             {"SELINUX=Enforcing\n", "enforcing", ""},
		"case of the key":                  {"selinux=enforcing\n", "", ""},
		"quotes":                           {"SELINUX=\"enforcing\"\nSELINUXTYPE='targeted'\n", "", "'targeted'"},
		"a comment is not a value":         {"# SELINUX=enforcing\nSELINUX=permissive # for now\n", "permissive", ""},
		"what follows the mode":            {"SELINUX=enforcing # for good\n", "enforcing", ""},
		"the end of a line of Windows":     {"SELINUX=enforcing\r\nSELINUXTYPE=targeted\r\n", "enforcing", "targeted"},
		"no line end":                      {"SELINUX=enforcing", "enforcing", ""},
		"an unknown value":                 {"SELINUX=on\n", "", ""},
		"an unknown value, then a mode":    {"SELINUX=on\nSELINUX=enforcing\n", "enforcing", ""},
		"quotes, then a mode, then more":   {"SELINUX=\"enforcing\"\nSELINUX=permissive\nSELINUX=enforcing\n", "permissive", ""},
		"a blank before the sign":          {"SELINUX =enforcing\n", "", ""},
		"blanks before the key":            {"  SELINUX=enforcing\n", "", ""},
		"export":                           {"export SELINUX=enforcing\n", "", ""},
		"a byte order mark":                {"\ufeffSELINUX=enforcing\n", "", ""},
		"a blank after the sign":           {"SELINUX= enforcing\n", "?", ""},
		"a blank, then another mode":       {"SELINUX=\tenforcing\nSELINUX=permissive\n", "?", ""},
		"a blank, then the same mode":      {"SELINUX= enforcing\nSELINUX=enforcing\n", "enforcing", ""},
		"a blank before a mode that fails": {"SELINUX= disabled\n", "disabled", ""},
		"a blank before the type":          {"SELINUX=enforcing\nSELINUXTYPE= targeted\n", "enforcing", " targeted"},
		"a prefix of the key":              {"SELINUXTYPE=targeted\n", "", "targeted"},
		"the last type counts":             {"SELINUX=enforcing\nSELINUXTYPE=mls\n  selinuxtype=minimum \n", "enforcing", "minimum"},
		"an empty file":                    {"", "", ""},
	} {
		got, err := collect(t, macCollector{}, hostfs.NewMemFS().AddFile("/etc/selinux/config", tc.text, 0o644, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		s := got.Value.(*MAC).Selinux.Settings
		mode := s["mode"].Value
		switch {
		case slices.Contains(got.Unknown, "selinux.settings.mode"):
			mode = "?"
		case !s["mode"].Explicit && mode == "permissive":
			mode = ""
		}
		if mode != tc.mode || s["type"].Value != tc.typ || (mode == "?") != (len(got.Skipped) > 0) {
			t.Errorf("%s: mode %q, want %q: %+v, %v", name, mode, tc.mode, s, got.Skipped)
		}
	}
}

// An unreadable file is unknown, so a check says ERROR and never takes it for "no SELinux".
func TestSelinuxConfigUnreadableIsUnknown(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS()
	m.AddFile("/etc/selinux/config", "SELINUX=enforcing\n", 0o644, 0, 0)
	m.SetError("/etc/selinux/config", errors.New("permission denied"))
	got, err := collect(t, macCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Unknown, []string{"selinux"}) || len(got.Skipped) != 1 || got.Value.(*MAC).Selinux.Present {
		t.Errorf("unreadable: %+v", got)
	}
}

// Without its file of the kernel, whether SELinux has a policy is known only when the configuration turns it off.
func TestSelinuxPolicyOfTheKernel(t *testing.T) {
	t.Parallel()
	const config, enforce, enforcing = "/etc/selinux/config", "/sys/fs/selinux/enforce", "SELINUX=enforcing\nSELINUXTYPE=targeted\n"
	for name, tt := range map[string]struct {
		config, filesystems, enforce string
		policy, unknown              bool
	}{
		"enforcing":              {enforcing, "nodev\tselinuxfs\n", "1", true, false},
		"in a container":         {enforcing, "nodev\tselinuxfs\n", "", false, true},
		"no configuration":       {"", "nodev\tselinuxfs\n", "", false, false},
		"turned off at the boot": {"SELINUX=disabled\n", "nodev\tselinuxfs\n", "", false, false},
		"another kernel":         {enforcing, "nodev\ttmpfs\n", "", false, false},
	} {
		m := hostfs.NewMemFS().AddFile("/proc/filesystems", tt.filesystems, 0o444, 0, 0).AddFile("/sys/module/apparmor/parameters/enabled", "N\n", 0o444, 0, 0)
		if tt.config != "" {
			m.AddFile(config, tt.config, 0o644, 0, 0)
		}
		if tt.enforce != "" {
			m.AddFile(enforce, tt.enforce, 0o644, 0, 0)
		}
		c, f := collectOf[MAC](t, macCollector{}, m, true)
		if unknown := slices.Contains(f.Unknown, "kernel.selinux_policy") || slices.Contains(f.Unknown, "kernel"); c.Kernel.SelinuxPolicy != tt.policy || unknown != tt.unknown {
			t.Errorf("%s: %+v, unknown %v", name, c.Kernel, f.Unknown)
		}
	}
}

// What the running kernel has, as the kernel's files say it.
func TestMACOfTheRunningKernel(t *testing.T) {
	t.Parallel()
	const plain, selinux = "nodev\tsysfs\nnodev\ttmpfs\n\text4\n", "nodev\tsysfs\nnodev\tselinuxfs\n\txfs\n"
	const enabled, enforce = "/sys/module/apparmor/parameters/enabled", "/sys/fs/selinux/enforce"
	for name, tc := range map[string]struct {
		files   map[string]string // "!" is a file that cannot be read
		want    MACKernel
		unknown bool
	}{
		"AppArmor":                      {map[string]string{"/proc/filesystems": plain, enabled: "Y\n", apparmorProfiles: "a (enforce)\n"}, MACKernel{Known: true, Apparmor: true}, false},
		"apparmor=0":                    {map[string]string{"/proc/filesystems": plain, enabled: "N\n"}, MACKernel{Known: true}, false},
		"SELinux":                       {map[string]string{"/proc/filesystems": selinux, enforce: "1", "/sys/module/x/y": ""}, MACKernel{Known: true, Selinux: true, SelinuxPolicy: true}, false},
		"setenforce 0":                  {map[string]string{"/proc/filesystems": selinux, enforce: "0", "/sys/module/x/y": ""}, MACKernel{Known: true, Selinux: true, SelinuxPermissive: true, SelinuxPolicy: true}, false},
		"SELinux seen from a container": {map[string]string{"/proc/filesystems": selinux, "/sys/module/x/y": ""}, MACKernel{Known: true, Selinux: true}, false},
		"neither":                       {map[string]string{"/proc/filesystems": plain, "/sys/module/x/y": ""}, MACKernel{Known: true}, false},
		"no sysfs":                      {map[string]string{"/proc/filesystems": plain}, MACKernel{}, true},
		"no proc":                       {map[string]string{enabled: "Y\n"}, MACKernel{}, true},
		"AppArmor cannot be read":       {map[string]string{"/proc/filesystems": plain, enabled: "!"}, MACKernel{}, true},
		"enforce cannot be read":        {map[string]string{"/proc/filesystems": selinux, enforce: "!", enabled: "N\n"}, MACKernel{}, true},
	} {
		m := hostfs.NewMemFS()
		for file, text := range tc.files {
			m.AddFile(file, text, 0o444, 0, 0)
			if text == "!" {
				m.SetError(file, fs.ErrPermission)
			}
		}
		for _, live := range []bool{true, false} {
			got, err := macCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, live))
			if err != nil {
				t.Fatal(err)
			}
			want, unknown := tc.want, tc.unknown
			if !live {
				want, unknown = MACKernel{}, false // the files of a mounted root say nothing of a kernel
			}
			if k := got.Value.(*MAC).Kernel; k != want || slices.Contains(got.Unknown, "kernel") != unknown || unknown != (len(got.Skipped) > 0) {
				t.Errorf("%s (live %v): %+v, unknown %v, %v", name, live, k, got.Unknown, got.Skipped)
			}
		}
	}
}

// A container on a host with SELinux does not see whether it only logs there: that matters where the file says enforcing.
func TestSelinuxModeUnknownInAContainer(t *testing.T) {
	t.Parallel()
	for mode, want := range map[string][]string{"enforcing": {"kernel.selinux_policy", "kernel.selinux_permissive"}, "permissive": {"kernel.selinux_policy"}, "disabled": nil} {
		m := hostfs.NewMemFS().AddFile("/proc/filesystems", "nodev\tselinuxfs\n", 0o444, 0, 0).AddDir("/sys/module", 0o755, 0, 0).
			AddFile("/etc/selinux/config", "SELINUX="+mode+"\n", 0o644, 0, 0)
		got, err := macCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, true))
		if err != nil || !slices.Equal(got.Unknown, want) || len(got.Skipped) != min(len(want), 1) {
			t.Errorf("%s: %+v, %v", mode, got, err)
		}
	}
}

// A mounted root has no running kernel to ask, but its boot menu has the arguments that count more than the file: the kernel reads
// selinux=, and libselinux the first enforcing= of the whole line, as atoi does.
func TestSelinuxOfTheBootMenu(t *testing.T) {
	t.Parallel()
	const file, custom, debian = "/etc/selinux/config", "/boot/grub2/custom.cfg", "/boot/grub/grub.cfg"
	const rescue = "/boot/loader/entries/*-0-rescue.conf:5"
	entry := func(options string) map[string]string {
		return map[string]string{rescueEntry: "title x\nlinux /vmlinuz\nversion 1\ninitrd /x\noptions " + options + "\n"}
	}
	for name, tc := range map[string]struct {
		changes map[string]string
		want    string // "?" before the start of the reason
	}{
		"as installed":                   {nil, "enforcing | /etc/selinux/config:22"},
		"grubby --args=enforcing=0":      {withArgs(t, "enforcing=0"), "permissive | enforcing=0 in " + rescue},
		"grubby --args=selinux=0":        {withArgs(t, "selinux=0"), "disabled | selinux=0 in " + rescue},
		"both":                           {entry("enforcing=0 selinux=0"), "disabled | selinux=0 in " + rescue},
		"enforcing=1":                    {withArgs(t, "enforcing=1 selinux=1"), "enforcing | "},
		"no number is 0":                 {entry("enforcing=off"), "permissive | "},
		"no value is 0":                  {entry("enforcing="), "permissive | "},
		"no =":                           {entry("enforcing selinux"), "enforcing | "},
		"a list without it":              {withArgs(t, "lsm=lockdown,yama,bpf"), "disabled | lsm= without selinux in " + rescue},
		"another module":                 {withArgs(t, "security=apparmor"), "disabled | security= with another module in " + rescue},
		"a list, and another module":     {withArgs(t, "security=apparmor lsm=yama,selinux"), "enforcing | "},
		"a list that ends at a variable": {map[string]string{rescueEntry: "linux /v\noptions lsm=yama,$x\n", custom: "set x=selinux\nset x=bpf\n"}, "? whether the kernel is started with SELinux enforcing is not known: /boot/loader/entries/*-0-rescue.conf:2: what a variable"},
		"grubenv of Enterprise Linux 8":  {map[string]string{rescueEntry: "linux /v\noptions $kernelopts\n", "/boot/grub2/grubenv": "kernelopts=quiet lsm=yama\n"}, "disabled | lsm= "},
		"only /etc/default/grub":         {map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"lsm=yama\"\n"}, "enforcing | "},
		"a kernel built without it":      {map[string]string{rockyConfig: "CONFIG_LSM=\"yama,selinux\"\n"}, "disabled | " + rockyConfig + " (a kernel that was built without selinux) in "},
		"a kernel before Linux 5.1":      {map[string]string{rockyConfig: "CONFIG_DEFAULT_SECURITY=\"selinux\"\nCONFIG_SECURITY_SELINUX=y\n", rescueEntry: "linux /v\noptions lsm=yama\n"}, "enforcing | "},
		"no number to the kernel":        {entry("selinux=0 selinux=0b1"), "disabled | "},
		"a number with a plus":           {entry("selinux=+0"), "disabled | "},
		"a number other than 0":          {entry("enforcing=01"), "enforcing | "},
		"the first enforcing counts":     {entry("enforcing=1 enforcing=0"), "enforcing | "},
		"the first one is 0":             {entry("enforcing=0 enforcing=1"), "permissive | "},
		"the last selinux counts":        {entry("selinux=0 selinux=1"), "enforcing | "},
		"the last selinux is 0":          {entry("selinux=1 selinux=0x0"), "disabled | "},
		"no number for the kernel":       {entry("selinux=off"), "enforcing | "},
		"after --":                       {entry("quiet -- selinux=0"), "enforcing | "},
		"after --, for libselinux":       {entry("quiet -- enforcing=0"), "permissive | "},
		"another argument":               {entry("xenforcing=0 my.selinux=0"), "enforcing | "},
		"grub.cfg":                       {map[string]string{custom: "menuentry x {\n linux16 /vmlinuz quiet enforcing=0\n}\n"}, "permissive | enforcing=0 in " + custom + ":2"},
		"grub.cfg of Debian":             {map[string]string{kernelEntry: "\x00", rescueEntry: "\x00", "/boot/grub2/grub.cfg": "\x00", debian: "menuentry 'Debian GNU/Linux' --class debian {\n\tif [ x$grub_platform = xxen ]; then insmod xzio; fi\n\tlinux\t/boot/vmlinuz-6.1.0-41-amd64 root=UUID=0 ro  quiet security=selinux enforcing=0\n}\n"}, "permissive | enforcing=0 in " + debian + ":3"},
		"in a variable":                  {map[string]string{rescueEntry: "linux /v\noptions $kernelopts\n", "/boot/grub2/grubenv": "kernelopts=enforcing=0\n"}, "permissive | "},
		"in one of two values":           {map[string]string{rescueEntry: "linux /v\noptions $x\n", custom: "set x=enforcing=0\nset x=quiet\n"}, "? whether the kernel is started with SELinux enforcing is not known: /boot/loader/entries/*-0-rescue.conf:2: what a variable"},
		"a variable that nobody knows":   {map[string]string{rescueEntry: "linux /v\noptions $kernelopts\n", "/boot/grub2/grub.cfg": ""}, "? "},
		"another entry that has it":      {map[string]string{rescueEntry: "linux /v\noptions $kernelopts\n", "/boot/grub2/grub.cfg": "", custom: "linux /v enforcing=0\n"}, "permissive | "},
		"the entry of the next kernel":   {map[string]string{"/etc/kernel/cmdline": "enforcing=0"}, "enforcing | "},
		"a unified kernel image":         {map[string]string{"/boot/efi/EFI/Linux/x.efi": "MZ"}, "? whether the kernel is started with SELinux enforcing is not known: /boot/efi/EFI/Linux/x.efi"},
		"no /boot":                       {map[string]string{kernelEntry: "\x00", rescueEntry: "\x00", "/boot/grub2/grub.cfg": "\x00", "/boot/grub2/grubenv": "\x00"}, "enforcing | /etc/selinux/config:22"},
		"the file says permissive":       {map[string]string{file: "SELINUX=permissive\n", rescueEntry: "linux /v\noptions selinux=0\n"}, "permissive | /etc/selinux/config:1"},
		"the file is not certain itself": {map[string]string{file: "SELINUX= enforcing\n", kernelEntry: "linux /v\noptions $kernelopts\n"}, "? /etc/selinux/config:1: blanks"},
	} {
		t.Run(name, func(t *testing.T) {
			changes := map[string]string{file: loadTree(t, "mac/rocky-9")[file]}
			maps.Copy(changes, tc.changes)
			m, f := collectOf[MAC](t, macCollector{}, kernelHost(t, changes), false)
			if got := said(f, "selinux.settings", "mode", m.Selinux.Settings); !strings.HasPrefix(got, tc.want) {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
			if !slices.Contains(f.Unknown, "selinux.settings.mode") && slices.Contains(f.Unknown, "selinux.settings.off_at_boot") {
				f.Skipped = f.Skipped[1:] // of the other fact
			}
			if len(f.Skipped) > 1 || strings.HasPrefix(tc.want, "?") != (len(f.Skipped) == 1) {
				t.Errorf("skipped %q", f.Skipped)
			}
		})
	}

	// Whether SELinux is off at the next start also counts when the file does not say enforcing.
	for name, tc := range map[string]struct{ config, options, want string }{
		"permissive":                    {"permissive", "quiet", "no | the boot menu"},
		"permissive, off at the start":  {"permissive", "selinux=0", "yes | selinux=0 in " + rescue},
		"enforcing, off at the start":   {"enforcing", "enforcing=0 selinux=0", "yes | selinux=0 in " + rescue},
		"only logs":                     {"enforcing", "enforcing=0", "no | "},
		"a list of modules without it":  {"enforcing", "lsm=lockdown,yama,bpf", "yes | lsm= without selinux in " + rescue},
		"an empty list":                 {"enforcing", "lsm=", "yes | lsm= without selinux in " + rescue},
		"a list with it":                {"enforcing", "security=apparmor lsm=lockdown,selinux,bpf", "no | "},
		"the last list counts":          {"enforcing", "lsm=selinux lsm=yama", "yes | lsm= "},
		"another one that is not there": {"permissive", "lsm=apparmor,selinux", "no | "},
		"after another large module":    {"permissive", "lsm=smack,selinux", "? whether the kernel is started with SELinux is not known: " + rescue + ": lsm= names smack before selinux, "},
		"another large module":          {"enforcing", "security=apparmor", "yes | security= with another module in " + rescue},
		"the last one counts":           {"enforcing", "security=apparmor security=selinux", "no | "},
		"for init":                      {"enforcing", "-- lsm=yama security=smack", "no | "},
		"permissive, unknown arguments": {"permissive", "$kernelopts", "? whether the kernel is started with SELinux is not known: "},
	} {
		changes := entry(tc.options)
		changes[file], changes["/boot/grub2/grub.cfg"] = "SELINUX="+tc.config+"\n", ""
		if strings.Contains(tc.options, "smack,") {
			changes[rockyConfig] = "\x00"
		}
		m, f := collectOf[MAC](t, macCollector{}, kernelHost(t, changes), false)
		if got := said(f, "selinux.settings", "off_at_boot", m.Selinux.Settings); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: off_at_boot is %s, want %s", name, got, tc.want)
		}
	}

	// A running host has a kernel to ask, and an unreadable entry can have an argument that no other one has.
	changes := withArgs(t, "enforcing=0")
	changes[file] = "SELINUX=enforcing\n"
	if m, _ := collectOf[MAC](t, macCollector{}, kernelHost(t, changes), true); m.Selinux.Settings["mode"].Value != "enforcing" {
		t.Errorf("running host: %+v", m.Selinux)
	}
	for _, unreadable := range []string{kernelEntry, debian} {
		_, f := collectOf[MAC](t, macCollector{}, kernelHost(t, map[string]string{file: "SELINUX=enforcing\n", debian: ""}).SetError(unreadable, fs.ErrPermission), false)
		if !slices.Equal(f.Unknown, []string{"selinux.settings.mode", "selinux.settings.off_at_boot"}) || strings.Contains(strings.Join(f.Skipped, ""), "4c4c4544") {
			t.Errorf("%s cannot be read: %v %v", unreadable, f.Unknown, f.Skipped)
		}
	}
}
