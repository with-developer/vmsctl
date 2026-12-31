package collect

import (
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	debianMenu   = "/boot/grub/grub.cfg"
	debianConfig = "/boot/config-6.1.0-50-amd64"
	ubuntuConfig = "/boot/config-6.8.0-31-generic"
	rockyConfig  = "/boot/config-5.14.0-741.38.1.el9_9.x86_64"
)

// menuHost is a Debian or an Ubuntu (testdata/mac: the grub.cfg of its grub-mkconfig, and the part about security of the configuration of its kernel) with AppArmor. The
// arguments are behind those of each entry.
func menuHost(t testing.TB, name, arguments string, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "mac/"+name)
	lines := strings.Split(files[debianMenu], "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "linux\t") {
			lines[i] = line + " " + arguments
		}
	}
	files[debianMenu] = strings.Join(lines, "\n")
	files["/etc/apparmor.d/usr.bin.man"] = "/usr/bin/man {\n}\n"
	maps.Copy(files, changes)
	m := hostfs.NewMemFS()
	for file, content := range files {
		if content != "\x00" {
			m.AddFile(file, content, 0o644, 0, 0)
		}
	}
	return m
}

func modeAtBoot(t testing.TB, m *hostfs.MemFS) string {
	t.Helper()
	mac, f := collectOf[MAC](t, macCollector{}, m, false)
	return said(f, "apparmor.settings", "mode_at_boot", mac.Apparmor.Settings)
}

// The arguments as security_init (security/security.c, since 6.19 lsm_init.c) and the parameters of AppArmor (security/apparmor/lsm.c) read them, from Linux 5.4 to 7.
func TestApparmorOfTheBootMenu(t *testing.T) {
	t.Parallel()
	const first = " in " + debianMenu + ":156"
	for name, tc := range map[string]struct{ arguments, want string }{
		"as installed":                       {"", "enforce | the boot menu"},
		"apparmor=0":                         {"apparmor=0", "disabled | apparmor=0" + first},
		"the last number counts":             {"apparmor=0 apparmor=1", "enforce | "},
		"what is no number does not count":   {"apparmor=0 apparmor=on", "disabled | "},
		"a plus":                             {"apparmor=+0", "disabled | "},
		"no number to the kernel":            {"apparmor=0 apparmor=0b1", "disabled | "},
		"the parameter of the module":        {"apparmor.enabled=N", "disabled | apparmor=0" + first},
		"both, the last one off":             {"apparmor=1 apparmor.enabled=off", "disabled | "},
		"both, the last one on":              {"apparmor.enabled=0 apparmor=1", "enforce | "},
		"on by the parameter":                {"apparmor=0 apparmor.enabled=Y", "enforce | "},
		"all profiles only log":              {"apparmor.mode=complain", "complain | apparmor.mode=complain" + first},
		"the last mode counts":               {"apparmor.mode=complain apparmor.mode=enforce", "enforce | "},
		"a mode that is not known":           {"apparmor.mode=complain apparmor.mode=Enforce", "complain | "},
		"a list without it":                  {"lsm=landlock,lockdown,yama,integrity", "disabled | lsm= without apparmor" + first},
		"a list with it":                     {"lsm=landlock,apparmor,bpf", "enforce | "},
		"an empty list":                      {"lsm=", "disabled | lsm= without apparmor"},
		"no value is no argument":            {"lsm security", "enforce | "},
		"the last list counts":               {"lsm=apparmor lsm=yama", "disabled | lsm= "},
		"the last list has it":               {"lsm=yama lsm=apparmor", "enforce | "},
		"capitals are another name":          {"lsm=AppArmor", "disabled | lsm= "},
		"a blank is a part of a name":        {`lsm="yama, apparmor"`, "disabled | lsm= "},
		"quotes":                             {`"lsm=yama,apparmor"`, "enforce | "},
		"unknown names":                      {"lsm=x,apparmor,y", "enforce | "},
		"twice in a list":                    {"lsm=apparmor,selinux,apparmor", "enforce | "},
		"SELinux before it":                  {"lsm=selinux,apparmor", "? whether the kernel is started with AppArmor enforcing is not known: " + debianMenu + ":156: lsm= names selinux before apparmor"},
		"SELinux before it, turned off":      {"lsm=selinux,apparmor selinux=0", "enforce | "},
		"smack before it, which has no such": {"lsm=smack,apparmor smack=0", "? "},
		"security=selinux":                   {"security=selinux", "disabled | security= with another module" + first},
		"security= of a small module":        {"security=yama", "disabled | "},
		"security= without a value":          {"security=", "disabled | "},
		"security=apparmor":                  {"security=selinux security=apparmor", "enforce | "},
		"a list counts more than security=":  {"lsm=yama,apparmor security=selinux", "enforce | "},
		"a list without it and security=":    {"lsm=yama security=apparmor", "disabled | lsm= "},
		"a list with it does not turn it on": {"lsm=apparmor apparmor=0", "disabled | apparmor=0"},
		"for init":                           {"-- lsm=yama security=selinux apparmor=0 apparmor.mode=complain", "enforce | "},
		"a comment":                          {"# apparmor=0", "enforce | "},
		"arguments in the initramfs":         {"bootconfig", "? whether the kernel is started with AppArmor enforcing is not known: " + debianMenu + ":156: with bootconfig"},
		"off, and more in the initramfs":     {"bootconfig apparmor=0", "disabled | "},
		"SELinux is not looked at":           {"selinux=0 enforcing=0", "enforce | "},
	} {
		if got := modeAtBoot(t, menuHost(t, "ubuntu-24.04", tc.arguments, nil)); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, tc.want)
		}
	}
}

func TestApparmorOfTheBootMenuInOtherPlaces(t *testing.T) {
	t.Parallel()
	const old = "CONFIG_DEFAULT_SECURITY=\"apparmor\"\nCONFIG_SECURITY_APPARMOR=y\n" // before Linux 5.1
	const custom, notKnown = "/boot/grub/custom.cfg", "? whether the kernel is started with AppArmor enforcing is not known: "
	for name, tc := range map[string]struct {
		changes map[string]string
		want    string
	}{
		"one entry of many":                {map[string]string{custom: "menuentry x {\n\tlinux /boot/vmlinuz-6.1.0-50-amd64 lsm=yama\n}\n"}, "disabled | lsm= without apparmor in " + custom + ":2"},
		"a variable of grub.cfg":           {map[string]string{custom: "set x=security=selinux\nlinux /boot/vmlinuz-6.1.0-50-amd64 $x\n"}, "disabled | security= "},
		"a variable of grubenv":            {map[string]string{custom: "linux /boot/vmlinuz-6.1.0-50-amd64 $x\n", "/boot/grub/grubenv": "x=security=selinux\n"}, "disabled | security= "},
		"a variable with several values":   {map[string]string{custom: "set x=lsm=yama\nset x=quiet\nlinux /vmlinuz $x\n"}, notKnown + custom + ":3: what a variable of GRUB"},
		"a variable that nobody knows":     {map[string]string{custom: "read x\nlinux /vmlinuz $x\n"}, notKnown + custom + ":2: what a variable of GRUB"},
		"the menu is not made again":       {map[string]string{grubDefaults: "GRUB_CMDLINE_LINUX=\"apparmor=0\"\n"}, "enforce | the boot menu"},
		"systemd-boot":                     {map[string]string{debianMenu: "\x00", kernelEntry: "linux /4c4c4544004b3610805ac3c04f4b3532/6.1.0-50-amd64/linux\noptions apparmor=0\n"}, "disabled | apparmor=0 in /boot/loader/entries/*-5.14"},
		"a unified kernel image":           {map[string]string{debianMenu: "\x00", "/boot/efi/EFI/Linux/x.efi": "MZ"}, notKnown + "/boot/efi/EFI/Linux/x.efi"},
		"no boot menu":                     {map[string]string{debianMenu: "\x00"}, "enforce | no boot menu was found"},
		"a kernel built without AppArmor":  {map[string]string{debianConfig: "CONFIG_LSM=\"yama,apparmor\"\n# CONFIG_SECURITY_APPARMOR is not set\n"}, "disabled | " + debianConfig + " (a kernel that was built without apparmor) in " + debianMenu + ":106"},
		"a kernel that starts SELinux":     {map[string]string{debianConfig: "CONFIG_LSM=\"yama,selinux\"\nCONFIG_SECURITY_APPARMOR=y\nCONFIG_SECURITY_SELINUX=y\n"}, "disabled | " + debianConfig + " (a kernel that was built to start without apparmor) in "},
		"a kernel before Linux 5.1":        {map[string]string{debianConfig: old, custom: "linux /boot/vmlinuz-6.1.0-50-amd64 lsm=yama\n"}, "enforce | "},
		"one that takes security= alone":   {map[string]string{debianConfig: old, custom: "linux /boot/vmlinuz-6.1.0-50-amd64 lsm=apparmor security=selinux\n"}, "disabled | security= "},
		"no configuration of a kernel":     {map[string]string{debianConfig: "\x00"}, "enforce | "},
		"one that is empty":                {map[string]string{debianConfig: ""}, "enforce | "},
		"a kernel without any module":      {map[string]string{debianConfig: "CONFIG_X=y\n# CONFIG_SECURITY is not set\n"}, "disabled | " + debianConfig + " (a kernel that was built without apparmor) in "},
		"one that names no list":           {map[string]string{debianConfig: "CONFIG_SECURITY_APPARMOR=y\n"}, notKnown + debianMenu + ":106: " + debianConfig + " does not say which"},
		"off until an argument":            {map[string]string{debianConfig: old + "CONFIG_SECURITY_APPARMOR_BOOTPARAM_VALUE=0\n"}, "disabled | " + debianConfig + " (a kernel that was built to start without apparmor) in "},
		"on until an argument":             {map[string]string{debianConfig: old + "CONFIG_SECURITY_APPARMOR_BOOTPARAM_VALUE=1\n"}, "enforce | "},
		"arguments in the kernel":          {map[string]string{debianConfig: old + "CONFIG_CMDLINE=\"quiet apparmor=0\"\n"}, notKnown + debianMenu + ":106: " + debianConfig + " has arguments in CONFIG_CMDLINE"},
		"other arguments in the kernel":    {map[string]string{debianConfig: old + "CONFIG_CMDLINE=\"console=ttyAMA0 dyndbg=\\\"x\\\"\"\n"}, "enforce | "},
		"beside the modules":               {map[string]string{debianConfig: "\x00", "/lib/modules/6.1.0-50-amd64/config": "CONFIG_LSM=\"yama\"\nCONFIG_SECURITY_APPARMOR=y\n"}, "disabled | /lib/modules/6.1.0-50-amd64/config "},
		"a link to a kernel":               {map[string]string{custom: "linux /vmlinuz quiet\n"}, "enforce | "},
		"a link, and kernels that differ":  {map[string]string{custom: "linux /vmlinuz quiet\n", "/boot/config-7": "CONFIG_LSM=\"yama\"\nCONFIG_SECURITY_APPARMOR=y\n"}, notKnown + custom + ":1: the kernels in /boot"},
		"a kernel with a name of its own":  {map[string]string{custom: "linux /vmlinuz-../../etc/x quiet\n"}, "enforce | "},
		"another kernel that nobody boots": {map[string]string{"/boot/config-7": "CONFIG_LSM=\"yama\"\nCONFIG_SECURITY_APPARMOR=y\n"}, "enforce | "},
	} {
		if got := modeAtBoot(t, menuHost(t, "debian-12", "", tc.changes)); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, tc.want)
		}
	}

	// What cannot be read is not known, also when it is all that there is. The configuration of a kernel matters without an argument for it only.
	for _, tc := range []struct {
		file, arguments string
		changes         map[string]string
		unknown         bool
	}{
		{debianMenu, "", nil, true},
		{"/boot/grub/custom.cfg", "", nil, true},
		{"/boot/grub/grubenv", "", nil, true},
		{debianConfig, "", nil, true},
		{debianConfig, "security=apparmor", nil, false},
		{"/boot", "", map[string]string{debianMenu: "linux /vmlinuz\n"}, true},
	} {
		m := menuHost(t, "debian-12", tc.arguments, tc.changes)
		if tc.file != "/boot" {
			m.AddFile(tc.file, "", 0o600, 0, 0)
		}
		if got := modeAtBoot(t, m.SetError(tc.file, fs.ErrPermission)); strings.HasPrefix(got, "? ") != tc.unknown {
			t.Errorf("%s cannot be read: %s", tc.file, got)
		}
	}

	// A host without AppArmor, a running one and an image have no such setting.
	if got := modeAtBoot(t, kernelHost(t, nil)); got != "neither known nor unknown" {
		t.Error(got)
	}
	if m, f := collectOf[MAC](t, macCollector{}, menuHost(t, "debian-12", "apparmor=0", nil), true); len(m.Apparmor.Settings) != 0 || slices.Contains(f.Unknown, "apparmor.settings.mode_at_boot") {
		t.Errorf("running: %+v %v", m.Apparmor, f.Unknown)
	}
}

// Debian and Ubuntu have SELinux in their kernels too, and start it with security=selinux.
func TestSelinuxOfTheBootMenuOfDebian(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ host, arguments, want string }{
		"Debian as installed":     {"debian-12", "", "? whether the kernel is started with SELinux enforcing is not known: " + debianMenu + ":106: " + debianConfig + " names apparmor before selinux"},
		"Debian with SELinux":     {"debian-12", "security=selinux", "enforcing | /etc/selinux/config:1"},
		"Debian, only logs":       {"debian-12", "security=selinux enforcing=0", "permissive | enforcing=0 in "},
		"Debian without AppArmor": {"debian-12", "lsm=yama,selinux", "enforcing | "},
		"Debian, AppArmor is off": {"debian-12", "apparmor=0 selinux=1", "enforcing | "},
		"Debian has no selinux=":  {"debian-12", "security=selinux selinux=0", "enforcing | "}, // CONFIG_SECURITY_SELINUX_BOOTPARAM is not set
		"Ubuntu, turned off":      {"ubuntu-24.04", "security=selinux selinux=0", "disabled | selinux=0 in "},
		"Ubuntu, not known":       {"ubuntu-24.04", "$kernelopts", "? whether the kernel is started with AppArmor enforcing is not known: " + debianMenu + ":156: what a variable"},
		"Ubuntu as installed":     {"ubuntu-24.04", "", "disabled | " + ubuntuConfig + " (a kernel that was built to start without selinux) in " + debianMenu + ":156"},
		"Ubuntu with SELinux":     {"ubuntu-24.04", "security=selinux", "enforcing | "},
	} {
		m, f := collectOf[MAC](t, macCollector{}, menuHost(t, tc.host, tc.arguments, map[string]string{selinuxConfig: "SELINUX=enforcing\n"}), false)
		if got := said(f, "selinux.settings", "mode", m.Selinux.Settings); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, tc.want)
		}
	}
}

// Neither the values in the boot menu nor the ID of the machine, which is in the name of a rescue kernel, are told.
func TestMACOfTheBootMenuHasNoSecrets(t *testing.T) {
	t.Parallel()
	const secret, id = "hunter2", "4c4c4544004b3610805ac3c04f4b3532"
	rescue := "/boot/config-0-rescue-" + id
	for _, arguments := range []string{"lsm=" + secret, "security=" + secret, "apparmor.mode=" + secret, "lsm=selinux," + secret + ",apparmor", ""} {
		for _, unreadable := range []bool{false, true} {
			m := menuHost(t, "debian-12", "", map[string]string{
				"/boot/grub/custom.cfg": "password_pbkdf2 root grub.pbkdf2.sha512.10000." + secret + "\nlinux /vmlinuz-0-rescue-" + id + " iscsi_password=" + secret + " " + arguments + "\n",
				rescue:                  "CONFIG_LSM=\"" + secret + "\"\nCONFIG_SECURITY_APPARMOR=y\n",
				selinuxConfig:           "SELINUX=enforcing\n",
			})
			if unreadable {
				m.SetError(rescue, fs.ErrPermission)
			}
			got, f := collectOf[MAC](t, macCollector{}, m, false)
			text := strings.Join(f.Skipped, " ") + got.Apparmor.Settings["mode_at_boot"].Source + got.Selinux.Settings["mode"].Source + got.Selinux.Settings["off_at_boot"].Source
			if text == "" || strings.Contains(text, secret) || strings.Contains(text, id) {
				t.Errorf("%q: %s", arguments, text)
			}
		}
	}
}

func FuzzKernelBuild(f *testing.F) {
	f.Add([]byte("CONFIG_LSM=\"yama,apparmor\"\r\nCONFIG_SECURITY_APPARMOR=y\n# CONFIG_SECURITY_SELINUX is not set\nCONFIG_DEFAULT_SECURITY=\"\""))
	fuzzCollector(f, macCollector{}, rockyConfig, "kernel/rocky-9")
}
