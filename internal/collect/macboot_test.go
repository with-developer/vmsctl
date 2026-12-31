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

// The issue #830: other menus, and what keeps vmsctl from knowing all of one.
func TestApparmorOfOtherBootMenus(t *testing.T) {
	t.Parallel()
	const (
		notKnown = "? whether the kernel is started with AppArmor enforcing is not known: "
		custom   = "/boot/grub/custom.cfg"
		firmware = "/boot/firmware/cmdline.txt"
		ext      = "/boot/extlinux/extlinux.conf"
		sdBoot   = "/boot/efi/loader/entries/debian-6.1.0-50-amd64.conf"
		without  = "CONFIG_LSM=\"\"\nCONFIG_SECURITY_APPARMOR=y\nCONFIG_DEFAULT_SECURITY=\"\"\n" // Raspberry Pi OS
		moved    = "DO NOT EDIT THIS FILE\n\nThe file you are looking for has moved to /boot/firmware/cmdline.txt\n"
		line     = "console=tty1 root=PARTUUID=1-02 rootwait"
	)
	for name, tc := range map[string]struct {
		grub    bool // the grub.cfg of Debian is there too
		changes map[string]string
		want    string
	}{
		"Raspberry Pi OS":                       {false, map[string]string{debianConfig: without, firmware: line + "\n"}, "disabled | " + debianConfig + " (a kernel that was built to start without apparmor) in " + firmware},
		"Raspberry Pi OS with AppArmor":         {false, map[string]string{debianConfig: without, firmware: line + " lsm=apparmor\n", "/boot/cmdline.txt": moved}, "enforce | the boot menu"},
		"with security=":                        {false, map[string]string{debianConfig: without, firmware: line + " apparmor=1 security=apparmor\n"}, "enforce | "},
		"only with apparmor=1":                  {false, map[string]string{debianConfig: without, firmware: line + " apparmor=1\n"}, "disabled | "},
		"its partition is not mounted":          {false, map[string]string{debianConfig: without, "/boot/cmdline.txt": moved}, notKnown + "no boot menu was found that has the arguments of the kernel, and without one: " + debianConfig + " (a kernel that was built to start"},
		"an older one":                          {false, map[string]string{"/boot/cmdline.txt": line + " apparmor=0"}, "disabled | apparmor=0 in /boot/cmdline.txt"},
		"Ubuntu on a Raspberry Pi":              {false, map[string]string{firmware: line, "/boot/firmware/config.txt": "[all]\ncmdline=cmdline.txt\nkernel=vmlinuz\n"}, "enforce | the boot menu"},
		"another file for the arguments":        {false, map[string]string{firmware: line, "/boot/firmware/config.txt": "cmdline=x.txt\r\n"}, notKnown + "/boot/firmware/config.txt can name"},
		"another directory":                     {false, map[string]string{firmware: line, "/boot/firmware/config.txt": "[all]\nos_prefix=current/\n"}, notKnown + "/boot/firmware/config.txt can name"},
		"two lines of arguments":                {false, map[string]string{firmware: line + "\napparmor=0\n"}, notKnown + firmware + ": the arguments of the kernel have to be on one line"},
		"two lines, off in the first":           {false, map[string]string{firmware: "apparmor=0\nquiet\n"}, "disabled | "},
		"a kernel without it and no menu":       {false, map[string]string{debianConfig: "CONFIG_LSM=\"yama\"\n# CONFIG_SECURITY_APPARMOR is not set\n"}, notKnown + "no boot menu was found"},
		"one kernel of two, and no menu":        {false, map[string]string{"/boot/config-7": without}, notKnown + "no boot menu was found"},
		"no menu, and a kernel of Debian":       {false, nil, "enforce | no boot menu was found"},
		"no menu and nothing in /boot":          {false, map[string]string{debianConfig: "\x00"}, "enforce | no boot menu was found"},
		"extlinux":                              {false, map[string]string{ext: "DEFAULT l0\nMENU TITLE x\nLABEL l0\n\tMENU LABEL Debian\n\tLINUX /boot/vmlinuz-6.1.0-50-amd64\n\tINITRD /boot/initrd\n\tAPPEND root=/dev/sda1 'ro\n"}, "enforce | the boot menu"},
		"extlinux, off in the second":           {false, map[string]string{ext: "label a\nkernel ../vmlinuz-6.1.0-50-amd64\nappend quiet\nlabel b\nkernel ../vmlinuz-6.1.0-50-amd64\nappend quiet ; apparmor=0\n"}, "disabled | apparmor=0 in " + ext + ":6"},
		"extlinux without arguments":            {false, map[string]string{debianConfig: without, ext: "label a\nlinux /Image\n"}, "disabled | " + debianConfig},
		"extlinux with arguments at the kernel": {false, map[string]string{ext: "label a\nkernel /Image apparmor=0\n"}, "disabled | apparmor=0 in " + ext},
		"extlinux with a variable":              {false, map[string]string{ext: "label a\nlinux /Image\nappend ${bootargs}\n"}, notKnown + ext + ":3: "},
		"extlinux with arguments for all":       {false, map[string]string{ext: "append quiet\nlabel a\nlinux /Image\n"}, notKnown + ext + ":1: "},
		"extlinux with another file":            {false, map[string]string{ext: "menu include x.conf\nlabel a\nlinux /Image\n"}, notKnown + ext + ":1: "},
		"systemd-boot, a semicolon":             {true, map[string]string{sdBoot: "linux /x/6.1.0-50-amd64/linux\noptions x=a;b ; apparmor=0\n"}, "disabled | apparmor=0 in " + sdBoot + ":2"},
		"systemd-boot, a number sign":           {true, map[string]string{sdBoot: "linux /x/6.1.0-50-amd64/linux\noptions quiet # apparmor=0\n"}, "disabled | "},
		"systemd-boot, an apostrophe":           {true, map[string]string{sdBoot: "linux /x/6.1.0-50-amd64/linux\noptions x=it's apparmor=0\n"}, "disabled | "},
		"systemd-boot, two lines":               {true, map[string]string{sdBoot: "linux /x/6.1.0-50-amd64/linux\noptions quiet\noptions apparmor=0\n"}, "disabled | "},
		"systemd-boot, and GRUB in /boot":       {true, map[string]string{kernelEntry: "linux /x/6.1.0-50-amd64/linux\noptions quiet ; apparmor=0\n"}, "disabled | "},
		"systemd-boot, as installed":            {true, map[string]string{sdBoot: "title Debian\nlinux /x/6.1.0-50-amd64/linux\noptions root=UUID=1 ro quiet\n"}, "enforce | "},
		"systemd-boot, a unified image":         {false, map[string]string{sdBoot: "title x\nefi /EFI/Linux/x.efi\n"}, notKnown + sdBoot + ":2: the entry starts a unified kernel image"},
		"systemd-boot, the key uki":             {false, map[string]string{sdBoot: "title x\nuki /x.efi\n"}, notKnown + sdBoot + ":2: "},
		"systemd-boot, another program":         {true, map[string]string{sdBoot: "title x\nefi /EFI/Microsoft/Boot/bootmgfw.efi\n"}, "enforce | "},
		"a kernel for the firmware":             {true, map[string]string{"/boot/efi/EFI/ubuntu/kernel.efi-6.8.0-1018-azure-fde": "MZ"}, notKnown + "/boot/efi/EFI/ubuntu/kernel.efi-6.8.0-1018-azure-fde is a kernel"},
		"boot loaders":                          {true, map[string]string{"/boot/efi/EFI/debian/grubx64.efi": "MZ", "/boot/efi/EFI/debian/shimx64.efi": "MZ", "/boot/efi/EFI/BOOT/BOOTX64.EFI": "MZ", "/boot/efi/EFI/systemd/systemd-bootx64.efi": "MZ", "/boot/efi/EFI/x": "a file"}, "enforce | "},
		"the grub.cfg of the EFI partition":     {true, map[string]string{"/boot/efi/EFI/debian/grub.cfg": "search.fs_uuid 1-2 root hd0,gpt2\nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n"}, "enforce | "},
		"Xen":                                   {true, map[string]string{custom: "multiboot2 /boot/xen.gz placeholder\nmodule2 /boot/vmlinuz-6.1.0-50-amd64 placeholder root=x apparmor=0\nmodule2 --nounzip /boot/initrd.img-6.1.0-50-amd64\n"}, "disabled | apparmor=0 in " + custom + ":2"},
		"Xen without such an argument":          {true, map[string]string{custom: "multiboot2 /boot/xen.gz placeholder apparmor=0\nmodule2 /boot/vmlinuz-6.1.0-50-amd64 placeholder root=x\nmodule2 --nounzip /boot/initrd.img-6.1.0-50-amd64\n"}, "enforce | "},
		"another file, and no cmdline.txt":      {false, map[string]string{"/boot/firmware/config.txt": "[all]\nos_prefix=current/\n", "/boot/firmware/current/cmdline.txt": "apparmor=0"}, notKnown + "/boot/firmware/config.txt can name"},
		"config.txt includes more":              {false, map[string]string{firmware: line, "/boot/firmware/config.txt": "include\tx.txt\n"}, notKnown + "/boot/firmware/config.txt can name"},
		"a kernel in EFI itself":                {true, map[string]string{"/boot/efi/EFI/linux.efi": "MZ"}, notKnown + "/boot/efi/EFI/linux.efi is a kernel"},
		"Xen, an option before the kernel":      {true, map[string]string{custom: "module2 --nounzip /boot/vmlinuz-6.1.0-50-amd64 placeholder apparmor=0\n"}, "disabled | "},
		"a script beside it":                    {true, map[string]string{custom: "source $prefix/x.cfg\n", "/boot/grub/x.cfg": "linux /vmlinuz apparmor=0\nsource $prefix/x.cfg\n"}, "disabled | apparmor=0 in /boot/grub/x.cfg:1"},
		"a harmless script beside it":           {true, map[string]string{custom: "source ${config_directory}/bootuuid.cfg\n", "/boot/grub/bootuuid.cfg": "set BOOT_UUID=\"1-2\"\n"}, "enforce | the boot menu"},
		"a script that is not there":            {true, map[string]string{custom: "if [ -f $prefix/x.cfg ]; then source $prefix/x.cfg; fi\n"}, "enforce | the boot menu"},
		"a script somewhere else":               {true, map[string]string{custom: "source (${root})/mine/custom.cfg\n", "/mine/custom.cfg": "linux /vmlinuz apparmor=0\n"}, "disabled | apparmor=0 in /mine/custom.cfg:1"},
		"a menu of another disk":                {true, map[string]string{custom: "configfile (hd0,1)/boot/grub/grub.cfg\n"}, notKnown + custom + ":1: "},
		"variables of a file in a variable":     {true, map[string]string{custom: "load_env -f $envfile\nlinux /vmlinuz $extra\n"}, notKnown + custom + ":1: "},
		"variables of another file":             {true, map[string]string{custom: "load_env -f /other/grubenv\n"}, notKnown + custom + ":1: "},
		"variables of a file beside it":         {true, map[string]string{custom: "load_env --file=$prefix/x.env x\n", "/boot/grub/x.env": "x=1\n"}, notKnown + custom + ":1: "},
		"a script in the format of another":     {true, map[string]string{custom: "syslinux_configfile $prefix/x.cfg\n", "/boot/grub/x.cfg": "label a\n"}, notKnown + custom + ":1: "},
		"the block of newer versions":           {true, map[string]string{custom: "if [ \"${env_block}\" ] ; then\n  set env_block=\"(${root})${env_block}\"\n  export env_block\n  load_env -f \"${env_block}\"\nfi\n"}, "enforce | the boot menu"},
		"variables in that block":               {true, map[string]string{custom: "load_env -f \"${env_block}\"\nlinux /vmlinuz $x\n", "/boot/grub/grubenv": "env_block=512+1\nx=quiet\n"}, notKnown + custom + ":2: what a variable"},
		"a custom.cfg beside a script":          {true, map[string]string{custom: "configfile /boot/grub/sub/menu.cfg\n", "/boot/grub/sub/menu.cfg": "source ${config_directory}/custom.cfg\n", "/boot/grub/sub/custom.cfg": "linux /vmlinuz apparmor=0\n"}, "disabled | apparmor=0 in /boot/grub/sub/custom.cfg:1"},
		"a grubenv beside a script":             {true, map[string]string{custom: "configfile /boot/grub/sub/menu.cfg\n", "/boot/grub/sub/menu.cfg": "load_env -f ${config_directory}/grubenv\nlinux /vmlinuz $x\n", "/boot/grub/sub/grubenv": "x=apparmor=0\n"}, "disabled | apparmor=0 in /boot/grub/sub/menu.cfg:2"},
		"two grubenv that differ":               {true, map[string]string{custom: "configfile /boot/grub/sub/menu.cfg\n", "/boot/grub/sub/menu.cfg": "load_env -f ${config_directory}/grubenv\nlinux /vmlinuz $x\n", "/boot/grub/sub/grubenv": "x=apparmor=0\n", "/boot/grub/grubenv": "x=quiet\n"}, notKnown},
		"a prefix on another disk":              {true, map[string]string{custom: "set prefix=(hd0,2)/mine\nconfigfile $prefix/menu.cfg\n"}, notKnown + custom + ":2: "},
		"the prefix of a volume":                {true, map[string]string{"/boot/efi/EFI/ubuntu/grub.cfg": "set prefix=($root)'/@/boot/grub'\nconfigfile $prefix/grub.cfg\n"}, "enforce | "},
		"a menu that is not mounted":            {false, map[string]string{"/boot/efi/EFI/debian/grub.cfg": "set prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n"}, notKnown + "/boot/efi/EFI/debian/grub.cfg:2: "},
		"normal with a file":                    {true, map[string]string{custom: "menuentry x { normal /mine/x.cfg }\n", "/mine/x.cfg": "linux /vmlinuz apparmor=0\n"}, "disabled | apparmor=0 in /mine/x.cfg:1"},
		"a menu of GRUB Legacy":                 {true, map[string]string{custom: "legacy_source /boot/grub/menu.lst\n"}, notKnown + custom + ":1: "},
		"entries of another menu":               {true, map[string]string{custom: "extract_entries_configfile $prefix/x.cfg\n"}, notKnown + custom + ":1: "},
		"systemd-boot, and an old stub of GRUB": {false, map[string]string{"/boot/efi/EFI/debian/grub.cfg": "configfile $prefix/grub.cfg\n", kernelEntry: "linux /x/6.1.0-50-amd64/linux\noptions quiet ; apparmor=0\n"}, "disabled | "},
		"SYSLINUX":                              {true, map[string]string{"/boot/efi/EFI/syslinux/syslinux.efi": "MZ"}, "enforce | "},
		"a file that is read":                   {true, map[string]string{custom: "if [ -f /x.cfg ]; then source /x.cfg; fi\n"}, notKnown + custom + ":1: GRUB reads another file here"},
		"a menu that is read":                   {true, map[string]string{custom: "menuentry x { configfile (hd0,1)/boot/x.cfg\n}\n"}, notKnown + custom + ":1: "},
		"variables that are read":               {true, map[string]string{custom: "load_env --file $prefix/x.env\n", "/boot/grub/x.env": ""}, notKnown + custom + ":1: "},
		"variables of grubenv":                  {true, map[string]string{custom: "load_env -f ${config_directory}/grubenv saved_entry\nload_env next_entry\n"}, "enforce | "},
		"the unit is masked":                    {true, map[string]string{custom: "linux /vmlinuz systemd.mask=x.service systemd.mask=apparmor.service systemd.mask=y.service\n"}, "disabled | systemd.mask=apparmor.service in " + custom + ":1"},
		"another unit is masked":                {true, map[string]string{custom: "linux /vmlinuz systemd.mask=x.service rd.systemd.mask=apparmor.service\n"}, "enforce | "},
	} {
		changes := map[string]string{}
		if !tc.grub {
			changes[debianMenu] = "\x00"
		}
		maps.Copy(changes, tc.changes)
		if got := modeAtBoot(t, menuHost(t, "debian-12", "", changes)); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, tc.want)
		}
	}

	m := menuHost(t, "debian-12", "", map[string]string{custom: "source $prefix/x.cfg\n"})
	m.AddSymlink("/boot/grub/x.cfg", "../efi/x.cfg")
	if got := modeAtBoot(t, m); !strings.HasPrefix(got, notKnown+"/boot/grub/x.cfg is a link to a file that is not there") {
		t.Errorf("a script on a file system that is not mounted: %s", got)
	}

	// What cannot be read is not known.
	for _, file := range []string{firmware, "/boot/firmware/config.txt", ext} {
		m := menuHost(t, "debian-12", "", map[string]string{debianMenu: "\x00", firmware: line, file: line})
		if got := modeAtBoot(t, m.SetError(file, fs.ErrPermission)); !strings.HasPrefix(got, notKnown) {
			t.Errorf("%s cannot be read: %s", file, got)
		}
	}
}

// One entry without SELinux fails mac.enabled, but where another one enforces, what SELinux needs is still asked for.
func TestSelinuxEnforcedAtBoot(t *testing.T) {
	t.Parallel()
	const quiet, notKnown = "linux /vmlinuz-5.14.0-741.38.1.el9_9.x86_64\noptions quiet ", "? whether "
	none := map[string]string{kernelEntry: "\x00", rescueEntry: "\x00", "/boot/grub2/grub.cfg": "\x00", "/boot/grub2/grubenv": "\x00"}
	with := func(of map[string]string, file, content string) map[string]string {
		out := map[string]string{file: content}
		maps.Copy(out, of)
		return out
	}
	for name, tc := range map[string]struct {
		config         string
		changes        map[string]string
		enforced, mode string
	}{
		"as installed":                                   {"enforcing", nil, "yes | ", "enforcing | /etc/selinux/config:1"},
		"off in the rescue entry":                        {"enforcing", map[string]string{rescueEntry: quiet + "selinux=0"}, "yes | ", "disabled | "},
		"only logs in the rescue entry":                  {"enforcing", map[string]string{rescueEntry: quiet + "enforcing=0"}, "yes | ", "permissive | "},
		"a list without it there":                        {"enforcing", map[string]string{rescueEntry: quiet + "lsm=yama"}, "yes | ", "disabled | "},
		"off in all":                                     {"enforcing", map[string]string{rescueEntry: quiet + "selinux=0", kernelEntry: quiet + "enforcing=0"}, "no | ", "disabled | "},
		"one is not known, the other is off":             {"enforcing", map[string]string{rescueEntry: quiet + "$x", kernelEntry: quiet + "selinux=0", "/boot/grub2/custom.cfg": "read x\n"}, notKnown, "disabled | "},
		"one is not known":                               {"enforcing", map[string]string{rescueEntry: quiet + "$x", "/boot/grub2/custom.cfg": "read x\n"}, "yes | ", notKnown},
		"more in the initramfs":                          {"permissive", map[string]string{rescueEntry: quiet + "bootconfig", kernelEntry: quiet}, notKnown, "permissive | "},
		"more in the initramfs, and a kernel without it": {"enforcing", map[string]string{rescueEntry: quiet + "bootconfig", kernelEntry: quiet + "bootconfig", rockyConfig: "CONFIG_LSM=\"yama\"\nCONFIG_SECURITY_SELINUX=y\n"}, notKnown, notKnown},
		"no menu":                         {"enforcing", none, "yes | no boot menu was found", "enforcing | "},
		"no menu, a kernel without it":    {"enforcing", with(none, rockyConfig, "CONFIG_LSM=\"yama\"\nCONFIG_SECURITY_SELINUX=y\n"), notKnown, notKnown},
		"no menu, permissive":             {"permissive", none, "no | no boot menu was found", "permissive | /etc/selinux/config:1"},
		"disabled in the file":            {"disabled", map[string]string{rescueEntry: quiet + "enforcing=1", kernelEntry: quiet + "enforcing=1"}, "no | /etc/selinux/config:1", "disabled | "},
		"permissive":                      {"permissive", nil, "no | ", "permissive | /etc/selinux/config:1"},
		"permissive, enforcing=1 in all":  {"permissive", map[string]string{rescueEntry: quiet + "enforcing=1", kernelEntry: quiet + "enforcing=1"}, "yes | enforcing=1 in ", "enforcing | enforcing=1 in /boot/loader/entries/*-0-rescue.conf:2"},
		"permissive, enforcing=1 in one":  {"permissive", map[string]string{kernelEntry: quiet + "enforcing=1"}, "yes | enforcing=1 in ", "permissive | /etc/selinux/config:1"},
		"permissive, a negative number":   {"permissive", map[string]string{rescueEntry: quiet + "enforcing=-1", kernelEntry: quiet + "enforcing=-1"}, "no | ", "permissive | "},
		"permissive, a number in quotes":  {"permissive", map[string]string{"/boot/grub2/grub.cfg": "\x00", "/boot/grub2/grubenv": "\x00", rescueEntry: quiet + `enforcing="1"`, kernelEntry: quiet + `enforcing="1"`}, "no | ", "permissive | "},
		"permissive, a word in quotes":    {"permissive", map[string]string{"/boot/grub2/grub.cfg": "\x00", "/boot/grub2/grubenv": "\x00", rescueEntry: quiet + `"enforcing=1"`, kernelEntry: quiet + `"enforcing=1"`}, "yes | ", "enforcing | "},
		"permissive, enforcing=1 and off": {"permissive", map[string]string{rescueEntry: quiet + "enforcing=1", kernelEntry: quiet + "enforcing=1 selinux=0"}, "yes | ", "permissive | "},
		"permissive, one is not known":    {"permissive", map[string]string{rescueEntry: quiet + "enforcing=1", kernelEntry: "linux /v\n\noptions enforcing=1\n"}, "yes | ", "permissive | "},
		"blanks in the file":              {" enforcing", nil, "? /etc/selinux/config:1: blanks", "? /etc/selinux/config:1: blanks"},
		"blanks before disabled":          {" disabled\nSELINUX=enforcing", nil, "? /etc/selinux/config:1: blanks", "? /etc/selinux/config:1: blanks"},
	} {
		changes := with(tc.changes, selinuxConfig, "SELINUX="+tc.config+"\n")
		m, f := collectOf[MAC](t, macCollector{}, kernelHost(t, changes), false)
		if got := said(f, "selinux.settings", "enforcing_at_boot", m.Selinux.Settings); !strings.HasPrefix(got, tc.enforced) {
			t.Errorf("%s: enforcing_at_boot\ngot  %s\nwant %s", name, got, tc.enforced)
		}
		if got := said(f, "selinux.settings", "mode", m.Selinux.Settings); !strings.HasPrefix(got, tc.mode) {
			t.Errorf("%s: mode\ngot  %s\nwant %s", name, got, tc.mode)
		}
	}
}

// Before Enterprise Linux 9 grubenv is a link into the EFI system partition. When that is not mounted, its variables are not known.
func TestLostGrubenv(t *testing.T) {
	t.Parallel()
	const entry = "linux /vmlinuz-5.14.0-741.38.1.el9_9.x86_64\noptions quiet "
	for name, tc := range map[string]struct {
		options, config string
		want, audit     string
	}{
		"a variable of it":             {"$kernelopts", "", "? whether ", "? "},
		"with a default in grub.cfg":   {"$kernelopts", "set kernelopts=quiet\n", "? whether ", "? "},
		"another one":                  {"$tuned_params", "", "? whether ", "? "},
		"one that grub.cfg sets":       {"$tuned_params", "set tuned_params=audit=1\n", "enforcing | ", "1 | "},
		"no variable":                  {"audit=1", "", "enforcing | ", "1 | "},
		"off, whatever a variable has": {"selinux=0", "", "disabled | ", "not set | "},
	} {
		m := kernelHost(t, map[string]string{
			selinuxConfig: "SELINUX=enforcing\n", rescueEntry: entry + tc.options + "\n", kernelEntry: entry + tc.options + "\n",
			"/boot/grub2/grub.cfg": tc.config, "/boot/grub2/grubenv": "\x00", "/etc/kernel/cmdline": "\x00",
		})
		m.AddSymlink("/boot/grub2/grubenv", "../efi/EFI/rocky/grubenv")
		mac, f := collectOf[MAC](t, macCollector{}, m, false)
		if got := said(f, "selinux.settings", "mode", mac.Selinux.Settings); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: mode is %s, want %s", name, got, tc.want)
		}
		boot, f := collectOf[Boot](t, bootCollector{}, m, false)
		if got := said(f, "arguments", "audit", boot.Arguments); !strings.HasPrefix(got, tc.audit) {
			t.Errorf("%s: audit is %s, want %s", name, got, tc.audit)
		}
	}
}

// An entry in /boot can be one of systemd-boot or of a GRUB whose grub.cfg is not there. The two read several lines of options, and quotes, in different ways.
func TestBootEntryOfAnUnknownLoader(t *testing.T) {
	t.Parallel()
	const entry = "linux /vmlinuz-5.14.0-741.38.1.el9_9.x86_64\noptions root=/dev/sda1 quiet\noptions audit=1 enforcing=1\n"
	for grub, want := range map[bool][2]string{true: {"? ", "permissive | "}, false: {"1 | ", "enforcing | "}} {
		m := kernelHost(t, map[string]string{
			selinuxConfig: "SELINUX=permissive\n", rescueEntry: entry, kernelEntry: entry, "/boot/grub2/grub.cfg": "\x00", "/boot/grub2/grubenv": "\x00", "/etc/kernel/cmdline": "\x00",
		})
		if grub {
			m.AddSymlink("/boot/grub2/grubenv", "../efi/EFI/rocky/grubenv")
		}
		mac, f := collectOf[MAC](t, macCollector{}, m, false)
		if got := said(f, "selinux.settings", "mode", mac.Selinux.Settings); !strings.HasPrefix(got, want[1]) {
			t.Errorf("grub %v: mode is %s, want %s", grub, got, want[1])
		}
		boot, f := collectOf[Boot](t, bootCollector{}, m, false)
		if got := said(f, "arguments", "audit", boot.Arguments); !strings.HasPrefix(got, want[0]) {
			t.Errorf("grub %v: audit is %s, want %s", grub, got, want[0])
		}
	}
}

// The facts about the arguments have the entries of /boot/grub only when a script of GRUB goes on there.
func TestBootArgumentsOfAScript(t *testing.T) {
	t.Parallel()
	b, f := collectOf[Boot](t, bootCollector{}, kernelHost(t, map[string]string{"/boot/grub2/custom.cfg": "configfile /boot/grub/grub.cfg\n", debianMenu: "linux /vmlinuz audit=0\n"}), false)
	if got := said(f, "arguments", "audit", b.Arguments); !strings.Contains(got, "0 in "+debianMenu+":1") {
		t.Error(got)
	}
}

func FuzzOtherBootMenus(f *testing.F) {
	f.Add([]byte("label a\nkernel /Image quiet\nappend apparmor=0 $x\nmenu include y\ninclude z"))
	fuzzCollector(f, macCollector{}, "/boot/extlinux/extlinux.conf", "kernel/rocky-9")
}

func FuzzKernelBuild(f *testing.F) {
	f.Add([]byte("CONFIG_LSM=\"yama,apparmor\"\r\nCONFIG_SECURITY_APPARMOR=y\n# CONFIG_SECURITY_SELINUX is not set\nCONFIG_DEFAULT_SECURITY=\"\""))
	fuzzCollector(f, macCollector{}, rockyConfig, "kernel/rocky-9")
}
