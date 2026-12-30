package collect

import (
	"context"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func collectFTP(t *testing.T, m *hostfs.MemFS) (*FTP, bool) {
	t.Helper()
	f, err := ftpCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, false))
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*FTP), f.Complete && len(f.Unknown) == 0
}

func vsftpd(conf string, extra map[string]string) *hostfs.MemFS {
	m := hostfs.NewMemFS().AddFile("/etc/vsftpd.conf", conf, 0o644, 0, 0)
	for name, text := range extra {
		m.AddFile(name, text, 0o644, 0, 0)
	}
	return m
}

const pamFtpusers = "auth required pam_listfile.so item=user sense=deny file=/etc/ftpusers onerr=succeed\n"

// The packaged vsftpd of Ubuntu 24.04 and Rocky Linux 9.
func TestFTPDistributionDefaults(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ubuntu-24.04", "rocky-9"} {
		t.Run(name, func(t *testing.T) {
			f, complete := collectFTP(t, fixtureFS(t, name))
			if !f.Present || !complete {
				t.Fatalf("%+v complete %v", f, complete)
			}
			if f.Banner != "default" || !f.RootDenied || f.Settings["anonymous_enable"].Value != "NO" || f.Settings["ssl_enable"].Value != "NO" {
				t.Errorf("%+v", f)
			}
		})
	}
	f, _ := collectFTP(t, fixtureFS(t, "ubuntu-24.04"))
	if f.RootDeniedBy != "/etc/ftpusers" || !f.Settings["ssl_enable"].Explicit {
		t.Errorf("ubuntu: %+v", f)
	}
	f, _ = collectFTP(t, fixtureFS(t, "rocky-9"))
	if f.RootDeniedBy != "/etc/vsftpd/ftpusers" || f.Settings["userlist_enable"].Value != "YES" {
		t.Errorf("rocky: %+v", f)
	}
}

func TestFTPBanner(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, conf string
		extra      map[string]string
		want       string
	}{
		{"the default shows the version", "anonymous_enable=NO\n", nil, "default"},
		{"a custom text", "ftpd_banner=Authorized users only.\n", nil, "custom"},
		{"a text with a version", "ftpd_banner=Welcome to vsFTPd 3.0.5\n", nil, "version"},
		{"a two-part number is not taken for a version", "ftpd_banner=Server 2.4 ready\n", nil, "custom"},
		{"a banner file", "banner_file=/etc/ftp.banner\n", map[string]string{"/etc/ftp.banner": "Authorized users only.\n"}, "custom"},
		{"a banner file with a version", "banner_file=/etc/ftp.banner\n", map[string]string{"/etc/ftp.banner": "vsftpd 3.0.5\n"}, "version"},
		{"the banner file overrides the text", "ftpd_banner=Authorized users only.\nbanner_file=/etc/ftp.banner\n", map[string]string{"/etc/ftp.banner": "vsftpd 3.0.5\n"}, "version"},
		{"a safe banner file over a text with a version", "ftpd_banner=vsftpd 3.0.5\nbanner_file=/etc/ftp.banner\n", map[string]string{"/etc/ftp.banner": "Authorized users only.\n"}, "custom"},
		{"an address and a policy number are no version", "ftpd_banner=Authorized users only. Contact 10.0.0.5 or see policy 2.1\n", nil, "custom"},
		{"a version number of three parts", "ftpd_banner=Server 3.0.5 ready\n", nil, "version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if f, _ := collectFTP(t, vsftpd(tt.conf, tt.extra)); f.Banner != tt.want {
				t.Errorf("banner = %q, want %q", f.Banner, tt.want)
			}
		})
	}
	// A banner file that cannot be read leaves the facts incomplete.
	if _, complete := collectFTP(t, vsftpd("banner_file=/etc/none\n", nil)); complete {
		t.Error("an unreadable banner_file must make the facts incomplete")
	}
}

func TestFTPRootDenied(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, conf string
		extra      map[string]string
		want       bool
	}{
		{"pam_listfile with root in the file", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": "daemon\nroot\n"}, true},
		{"root is not in the file", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": "daemon\n"}, false},
		{"no pam_listfile line", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": "auth required pam_shells.so\n", "/etc/ftpusers": "root\n"}, false},
		{"allow, not deny", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": "auth required pam_listfile.so item=user sense=allow file=/etc/ftpusers onerr=fail\n", "/etc/ftpusers": "root\n"}, false},
		{"a pam_listfile that is only optional", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": "auth optional pam_listfile.so item=user sense=deny file=/etc/ftpusers\nauth required pam_unix.so\n", "/etc/ftpusers": "root\n"}, false},
		{"the default PAM service is ftp", "", map[string]string{"/etc/pam.d/ftp": pamFtpusers, "/etc/ftpusers": "root\n"}, true},
		{"the user list denies", "userlist_enable=YES\n", map[string]string{"/etc/vsftpd.user_list": "root\nbin\n"}, true},
		{"the user list is not enabled", "userlist_enable=NO\n", map[string]string{"/etc/vsftpd.user_list": "root\n"}, false},
		{"the user list allows", "userlist_enable=YES\nuserlist_deny=NO\n", map[string]string{"/etc/vsftpd.user_list": "root\n"}, false},
		{"a named user list", "userlist_enable=YES\nuserlist_file=/etc/denied\n", map[string]string{"/etc/denied": "root\n"}, true},
		{"nothing refuses root", "anonymous_enable=NO\n", nil, false},
		{"only the default user list of this packaging counts", "userlist_enable=YES\n", map[string]string{"/etc/vsftpd/user_list": "root\n"}, false},
		{"an allow list that does not hold root", "userlist_enable=YES\nuserlist_deny=NO\n", map[string]string{"/etc/vsftpd.user_list": "alice\n"}, true},
		{"an allow list that holds root", "userlist_enable=YES\nuserlist_deny=NO\n", map[string]string{"/etc/vsftpd.user_list": "root\nalice\n"}, false},
		{"a bracketed control that dies", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": "auth [default=die] pam_listfile.so item=user sense=deny file=/etc/ftpusers onerr=succeed\n", "/etc/ftpusers": "root\n"}, true},
		{"a sufficient rule before pam_listfile may let root skip it", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": "auth sufficient pam_succeed_if.so user = root\n" + pamFtpusers, "/etc/ftpusers": "root\n"}, false},
		{"an include before pam_listfile", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": "@include common-auth\n" + pamFtpusers, "/etc/pam.d/common-auth": "auth sufficient pam_unix.so\n", "/etc/ftpusers": "root\n"}, false},
		{"an include after pam_listfile", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers + "@include common-auth\n", "/etc/pam.d/common-auth": "auth sufficient pam_unix.so\n", "/etc/ftpusers": "root\n"}, true},
		// pam_listfile takes one CR off a line, and vsftpd nothing: any other
		// blank next to root makes it another name (vsftpd 3.0.2 and 3.0.5).
		{"ftpusers: a space after root", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": "root \n"}, false},
		{"ftpusers: a tab after root", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": "root\t\n"}, false},
		{"ftpusers: a space before root", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": " root\n"}, false},
		{"ftpusers: CRLF", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": "bin\r\nroot\r\n"}, true},
		{"ftpusers: a CR at the end of the file", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": "bin\nroot\r"}, true},
		{"ftpusers: two CRs", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": "root\r\r\n"}, false},
		{"ftpusers: no newline at the end", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": "bin\nroot"}, true},
		{"user list: CRLF", "userlist_enable=YES\n", map[string]string{"/etc/vsftpd.user_list": "root\r\nbin\r\n"}, false},
		{"user list: a space after root", "userlist_enable=YES\n", map[string]string{"/etc/vsftpd.user_list": "root \n"}, false},
		{"user list: a space before root", "userlist_enable=YES\n", map[string]string{"/etc/vsftpd.user_list": " root\n"}, false},
		{"user list: no newline at the end", "userlist_enable=YES\n", map[string]string{"/etc/vsftpd.user_list": "bin\nroot"}, true},
		{"user list: root after what vsftpd reads", "userlist_enable=YES\n", map[string]string{"/etc/vsftpd.user_list": strings.Repeat("x\n", vsftpdMaxFile/2) + "root\n"}, false},
		{"an allow list with CRLF holds nobody", "userlist_enable=YES\nuserlist_deny=NO\n", map[string]string{"/etc/vsftpd.user_list": "root\r\n"}, true},
		{"a CR in the name of the file of pam_listfile", "pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": "auth required pam_listfile.so item=user sense=deny onerr=succeed file=/etc/ftpusers\r\n", "/etc/ftpusers": "root\n"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if f, _ := collectFTP(t, vsftpd(tt.conf, tt.extra)); f.RootDenied != tt.want {
				t.Errorf("root_denied = %v, want %v (%+v)", f.RootDenied, tt.want, f)
			}
		})
	}
}

// The PAM file of vsftpd, as real logins of root to vsftpd 3.0.2 and 3.0.5 show
// it (CentOS 7, Rocky Linux 9, Debian 12, Ubuntu 24.04).
func TestFTPRootDeniedByPAM(t *testing.T) {
	t.Parallel()
	const unix = "auth required pam_unix.so\n"
	list := func(args string) string { return "auth required pam_listfile.so " + args + "\n" + unix }
	for name, tc := range map[string]struct{ stack, by string }{
		"nothing refuses root":                                 {unix, ""},
		"an earlier sufficient pam_listfile that lets root in": {"auth sufficient pam_listfile.so item=user sense=allow file=/etc/admins onerr=fail\n" + pamFtpusers + unix, ""},
		"an earlier sufficient pam_listfile for others":        {"auth sufficient pam_listfile.so item=user sense=allow file=/etc/guests onerr=fail\n" + pamFtpusers + unix, "/etc/ftpusers"},
		"a comment at the end of the file name":                {"auth required pam_listfile.so item=user sense=deny onerr=succeed file=/etc/ftpusers# note\n" + unix, "/etc/ftpusers"},
		"a comment before file=":                               {list("item=user sense=deny onerr=succeed # file=/etc/ftpusers"), ""},
		"a continued line":                                     {"auth required pam_listfile.so \\\n item=user sense=deny file=/etc/ftpusers\n" + unix, "/etc/ftpusers"},
		"continued into the arguments of another module":       {"auth required pam_permit.so \\\n" + pamFtpusers + unix, ""},
		"[default=1]":                                          {"auth [default=1] pam_permit.so\n" + pamFtpusers + unix, ""},
		"[default=done]":                                       {"auth [default=done] pam_permit.so\n" + pamFtpusers + unix, ""},
		"[ success = 1 ]":                                      {"auth [ success = 1 default=ignore ] pam_permit.so\n" + pamFtpusers + unix, ""},
		"a jump that ends at pam_listfile":                     {"auth [success=1 default=ignore] pam_permit.so\nauth optional pam_permit.so\n" + pamFtpusers + unix, "/etc/ftpusers"},
		"a refusal that the control ignores":                   {"auth [auth_err=ignore default=die] pam_listfile.so item=user sense=deny file=/etc/ftpusers\n" + unix, ""},
		"a refusal that the control names":                     {"auth [success=ok auth_err=die default=ignore] pam_listfile.so item=user sense=deny file=/etc/ftpusers\n" + unix, "/etc/ftpusers"},
		"a reset after pam_listfile":                           {pamFtpusers + "auth [default=reset] pam_permit.so\n" + unix, ""},
		"upper case":                                           {"AUTH REQUIRED pam_listfile.so item=user sense=deny file=/etc/ftpusers\n" + unix, "/etc/ftpusers"},
		"SUFFICIENT in upper case":                             {"auth SUFFICIENT pam_permit.so\n" + pamFtpusers + unix, ""},
		"-auth include":                                        {"-auth include lets-in\n" + pamFtpusers + unix, ""},
		"an include that lets nobody in":                       {"auth include plain\n" + pamFtpusers + unix, "/etc/ftpusers"},
		"a substack that lets root in ends only itself":        {"auth substack lets-in\n" + pamFtpusers + unix, "/etc/ftpusers"},
		"pam_listfile in an include":                           {"auth include lists\n" + unix, "/etc/ftpusers"},
		"pam_unix first, and sufficient":                       {"auth sufficient pam_unix.so\n" + pamFtpusers + "auth required pam_deny.so\n", ""},
		"two lists":                                            {pamFtpusers + "auth required pam_listfile.so item=user sense=deny file=/etc/admins\n" + unix, "/etc/ftpusers"},
		"a list that does not count":                           {"auth optional pam_listfile.so item=user sense=deny file=/etc/ftpusers\nauth required pam_deny.so\n", "/etc/pam.d/vsftpd"},
		"a module that changes nothing":                        {"auth optional pam_x.so\nauth sufficient pam_unix.so\n" + pamFtpusers + "auth required pam_deny.so\n", ""},
		"a module that gives ignore, before a list":            {"auth required pam_env.so\nauth required pam_nologin.so\n" + pamFtpusers + unix, "/etc/ftpusers"},
		"a jump over a list, for ignore":                       {"auth [success=ok default=1] pam_nologin.so\n" + pamFtpusers + unix, ""},
		"a jump over a list, for success":                      {"auth [success=1 default=ignore] pam_nologin.so\n" + pamFtpusers + unix, "/etc/ftpusers"},
		"a jump over a list, for a type without a function":    {"auth [success=ok default=1] pam_umask.so\n" + pamFtpusers + unix, ""},
		"a jump over a module that gives ignore, and no list":  {"auth [success=1 default=ignore] pam_x.so\nauth required pam_env.so\n" + unix, ""},
		"a directory, and no list":                             {"auth sufficient pam_sss.so\nauth sufficient pam_unix.so\nauth required pam_deny.so\n", ""},
		"another module refuses root":                          {"auth requisite pam_succeed_if.so uid >= 1000 quiet\n" + unix, "/etc/pam.d/vsftpd"},
		"apply= is not for item=user":                          {list("item=user sense=deny file=/etc/ftpusers apply=@guests"), "/etc/ftpusers"},
		"an empty apply= is an error":                          {list("item=user sense=deny file=/etc/ftpusers apply= onerr=succeed"), ""},
		"an unknown option after onerr=succeed":                {list("item=user sense=deny file=/etc/ftpusers onerr=succeed x=1"), ""},
		"an unknown option before onerr=succeed":               {list("x=1 item=user sense=deny file=/etc/ftpusers onerr=succeed"), "/etc/pam.d/vsftpd"},
		"a word that is no option":                             {list("quiet x item=user sense=deny file=/etc/ftpusers onerr=succeed"), "/etc/ftpusers"},
		"an allow list without root":                           {list("item=user sense=allow file=/etc/guests"), "/etc/guests"},
		"the last file= counts":                                {list("item=user sense=deny file=/etc/ftpusers file=/etc/guests"), ""},
		"the last sense= counts":                               {list("item=user sense=deny file=/etc/ftpusers sense=allow"), ""},
		"no such file, onerr=succeed":                          {list("item=user sense=deny file=/etc/none onerr=succeed"), ""},
		"no such file":                                         {list("item=user sense=deny file=/etc/none"), "/etc/none"},
		"a link, which pam_listfile does not trust":            {list("item=user sense=deny file=/etc/link onerr=succeed"), "/etc/link"},
		"a list that all can write":                            {list("item=user sense=deny file=/etc/open onerr=succeed"), "/etc/open"},
		"both kinds for pam_usertype":                          {"auth required pam_usertype.so isregular issystem\n" + unix, ""},
		"a rule of another type without a control":             {pamFtpusers + unix + "session pam_permit.so\n", "/etc/ftpusers"},
		"one in an include":                                    {"auth include broken\n" + unix, "/etc/ftpusers"},
		"the terminal":                                         {list("item=tty sense=deny file=/etc/ftpusers"), ""},
		"what is after a NUL does not count":                   {list("item=user sense=deny file=/etc/nul"), "/etc/nul"},
	} {
		m := vsftpd("pam_service_name=vsftpd\n", map[string]string{
			"/etc/pam.d/vsftpd": tc.stack, "/etc/pam.d/lets-in": "auth sufficient pam_permit.so\n", "/etc/pam.d/plain": "auth required pam_env.so\n", "/etc/pam.d/lists": pamFtpusers, "/etc/pam.d/broken": pamFtpusers + "account pam_unix.so\n",
			"/etc/ftpusers": "bin\nroot\n", "/etc/admins": "root\n", "/etc/guests": "alice\n", "/etc/nul": "root\x00x\n",
		}).AddSymlink("/etc/link", "/etc/guests").AddFile("/etc/open", "alice\n", 0o666, 0, 0)
		f, complete := collectFTP(t, m)
		if f.RootDeniedBy != tc.by || f.RootDenied != (tc.by != "") || !complete {
			t.Errorf("%s: denied %v by %q (complete %v), want %q", name, f.RootDenied, f.RootDeniedBy, complete, tc.by)
		}
	}
}

// With UID_MIN 0, pam_usertype takes root for a regular user. Each was run on Rocky Linux 8 and 9, Ubuntu 24.04, and
// Debian 12, where root is never one, and 13: by is "" when root gets in on any of them.
func TestFTPRootIsRegular(t *testing.T) {
	t.Parallel()
	const refused = "/etc/pam.d/vsftpd"
	for defs, by := range map[string]string{
		"UID_MIN 0": "", "  UID_MIN\t\t 00": "", "UID_MIN +0": "", "UID_MIN -0": "", "UID_MIN \"0\"": "", "UID_MIN=0": "", "uid_min = 0": "", "UID_MIN 0 # x": "", "UID_MIN 0#x": "", "UID_MIN 0\r": "",
		"UID_MIN 0\nUID_MIN 1000": "",
		"":                        refused, "UID_MIN 1000": refused, "#UID_MIN 0": refused, "UID_MIN 0x0": refused, "UID_MIN -1": refused, "UID_MIN 0 x": refused, "UID_MIN": refused, "UID_MIN 08": refused,
		"UID_MIN 1000\nSYS_UID_MIN 0": refused, "GID_MIN 0": refused,
	} {
		for _, file := range []string{"/etc/login.defs", "/etc/login.defs.d/a.defs"} { // the second as on Rocky Linux 9
			f, complete := collectFTP(t, vsftpd("pam_service_name=vsftpd\n", map[string]string{
				refused: "auth required pam_usertype.so isregular\nauth required pam_unix.so\n", file: defs + "\n",
			}))
			if f.RootDeniedBy != by || f.RootDenied != (by != "") || !complete {
				t.Errorf("%q in %s: denied %v by %q (complete %v), want %q", defs, file, f.RootDenied, f.RootDeniedBy, complete, by)
			}
		}
	}
	// A list still refuses root.
	f, _ := collectFTP(t, vsftpd("pam_service_name=vsftpd\n", map[string]string{
		refused: pamFtpusers + "auth required pam_usertype.so isregular\nauth required pam_unix.so\n", "/etc/ftpusers": "root\n", "/etc/login.defs": "UID_MIN 0\n",
	}))
	if f.RootDeniedBy != "/etc/ftpusers" {
		t.Errorf("a list that has root: denied by %q", f.RootDeniedBy)
	}
}

// A module that is not installed gives neither a success nor "ignore": on Debian 12 without pam_unix2, root gets in with the first stack.
func TestFTPModuleNotInstalled(t *testing.T) {
	t.Parallel()
	const unix = "auth required pam_unix.so\n"
	for name, tc := range map[string]struct{ stack, modules, by string }{
		"it skips the list":      {"auth [success=ok default=1] pam_unix2.so\n" + pamFtpusers + unix, "permit unix listfile", ""},
		"installed":              {"auth [success=ok default=1] pam_unix2.so\n" + pamFtpusers + unix, "permit unix unix2 listfile", "/etc/ftpusers"},
		"not known":              {"auth [success=ok default=1] pam_unix2.so\n" + pamFtpusers + unix, "", "/etc/ftpusers"},
		"it refuses everyone":    {"auth required pam_x.so\n" + unix, "permit unix", "/etc/pam.d/vsftpd"},
		"it does not matter":     {"auth optional pam_x.so\n" + pamFtpusers + unix, "permit unix listfile", "/etc/ftpusers"},
		"another one lets in":    {"auth sufficient pam_sss.so\n-auth optional pam_x.so\nauth required pam_deny.so\n", "permit sss deny", ""},
		"no module for the list": {"auth optional pam_listfile.so item=user sense=deny file=/etc/ftpusers\n" + unix, "permit unix", ""},
	} {
		files := map[string]string{"/etc/pam.d/vsftpd": tc.stack, "/etc/ftpusers": "root\n"}
		for _, module := range strings.Fields(tc.modules) {
			files["/usr/lib64/security/pam_"+module+".so"] = "x"
		}
		if f, complete := collectFTP(t, vsftpd("pam_service_name=vsftpd\n", files)); f.RootDeniedBy != tc.by || !complete {
			t.Errorf("%s: denied by %q (complete %v), want %q", name, f.RootDeniedBy, complete, tc.by)
		}
	}
}

// Which file has the auth rules of the service.
func TestFTPServiceFile(t *testing.T) {
	t.Parallel()
	const open = "auth required pam_unix.so\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  bool
	}{
		"the name in lower case":                   {map[string]string{"/etc/pam.d/vsftpd": pamFtpusers + open}, true},
		"the directory of the distribution":        {map[string]string{"/usr/lib/pam.d/vsftpd": pamFtpusers + open}, true},
		"that of /etc comes first":                 {map[string]string{"/usr/lib/pam.d/vsftpd": pamFtpusers + open, "/etc/pam.d/vsftpd": open}, false},
		"other is for a service without a file":    {map[string]string{"/etc/pam.d/other": pamFtpusers + open}, true},
		"other lets root in":                       {map[string]string{"/etc/pam.d/other": open}, false},
		"other is for one without auth rules":      {map[string]string{"/etc/pam.d/vsftpd": "account required pam_permit.so\n", "/etc/pam.d/other": open}, false},
		"other refuses root for one without rules": {map[string]string{"/etc/pam.d/vsftpd": "account required pam_permit.so\n", "/etc/pam.d/other": pamFtpusers + open}, true},
		"no PAM file at all":                       {nil, false},
	} {
		m := vsftpd("pam_service_name=VSFTPD\n", tc.files).AddFile("/etc/ftpusers", "root\n", 0o644, 0, 0).AddFile("/usr/lib64/libpam.so.0", "/usr/lib/pam.d/%s", 0o755, 0, 0)
		if f, complete := collectFTP(t, m); f.RootDenied != tc.want || !complete {
			t.Errorf("%s: denied %v (complete %v), want %v", name, f.RootDenied, complete, tc.want)
		}
	}
}

// Whether root is refused is not known, unless the user list refuses it anyway.
func TestFTPRootUnknown(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ stack, users string }{
		"a module that may let root in first":      {"auth sufficient pam_ldap.so\n" + pamFtpusers + "auth required pam_unix.so\n", "root\n"},
		"a module that may give ignore":            {"auth [success=ok default=1] pam_cap.so\n" + pamFtpusers + "auth required pam_unix.so\n", "root\n"},
		"a condition after a directory":            {"auth sufficient pam_ldap.so\nauth requisite pam_succeed_if.so user != root\nauth required pam_unix.so\n", "root\n"},
		"a list of groups, one name before 1.4":    {"auth required pam_succeed_if.so user notingroup root:bin\nauth required pam_unix.so\n", "root\n"},
		"a long line, which old modules cut":       {"auth required pam_listfile.so item=user sense=allow file=/etc/ftpusers\nauth required pam_unix.so\n", strings.Repeat("-", 255) + "root\nalice\n"},
		"the same in a list of who is refused":     {pamFtpusers + "auth required pam_unix.so\n", strings.Repeat("-", 255) + "root\n"},
		"a CR in a line, where new modules end it": {"auth required pam_listfile.so item=user sense=allow file=/etc/ftpusers\nauth required pam_unix.so\n", "root\r\r\n"},
		"a rule of no type":                        {pamFtpusers + "auth required pam_unix.so\nsesion optional pam_permit.so\n", "root\n"},
		"an include that is not there":             {pamFtpusers + "auth include none\n", "root\n"},
		"a rule without a module":                  {"auth required\n" + pamFtpusers, "root\n"},
		"a continued line before a blank one":      {"auth required pam_env.so \\\n\n" + pamFtpusers + "auth required pam_unix.so\n", "root\n"},
		"a list that vmsctl does not read":         {"auth required pam_listfile.so item=user sense=deny file=/etc/shadow\n", "root\n"},
	} {
		files := map[string]string{"/etc/pam.d/vsftpd": tc.stack, "/etc/ftpusers": tc.users, "/etc/shadow": "root:x:1::::::\n", "/etc/group": "root:x:0:\nbin:x:1:\n", "/etc/vsftpd.user_list": "root\n"}
		if f, complete := collectFTP(t, vsftpd("pam_service_name=vsftpd\n", files)); complete || f.RootDenied {
			t.Errorf("%s: denied %v (complete %v), want it unknown", name, f.RootDenied, complete)
		}
		if f, complete := collectFTP(t, vsftpd("pam_service_name=vsftpd\nuserlist_enable=YES\n", files)); !complete || f.RootDeniedBy != "/etc/vsftpd.user_list" {
			t.Errorf("%s, with a user list: denied by %q (complete %v)", name, f.RootDeniedBy, complete)
		}
	}
}

// A value of userlist_deny that vsftpd does not take is no allow list, and what
// refuses root is named by the file that it is in.
func TestFTPRootDeniedBy(t *testing.T) {
	t.Parallel()
	if f, _ := collectFTP(t, vsftpd("userlist_enable=YES\nuserlist_deny=NO # note\n", map[string]string{"/etc/vsftpd.user_list": "alice\n"})); f.RootDenied {
		t.Errorf("denied by %q", f.RootDeniedBy)
	}
	if f, _ := collectFTP(t, vsftpd("", map[string]string{"/etc/pam.d/other": "auth required pam_deny.so\n"})); f.RootDeniedBy != "/etc/pam.d/other" {
		t.Errorf("denied by %q, want the file other", f.RootDeniedBy)
	}
}

// What the checks cannot see makes the facts incomplete.
func TestFTPIncomplete(t *testing.T) {
	t.Parallel()
	both := vsftpd("anonymous_enable=NO\n", nil).AddFile("/etc/vsftpd/vsftpd.conf", "anonymous_enable=YES\n", 0o644, 0, 0)
	if _, complete := collectFTP(t, both); complete {
		t.Error("two default configurations must make the facts incomplete")
	}
	other := hostfs.NewMemFS().AddFile("/etc/vsftpd/vsftpd.conf", "ssl_enable=YES\n", 0o644, 0, 0).AddFile("/etc/vsftpd/ftp-public.conf", "ssl_enable=NO\n", 0o644, 0, 0)
	if _, complete := collectFTP(t, other); complete {
		t.Error("another vsftpd configuration must make the facts incomplete")
	}
	long := vsftpd("pam_service_name=vsftpd\n", map[string]string{"/etc/pam.d/vsftpd": pamFtpusers, "/etc/ftpusers": strings.Repeat("x", 2<<20) + "\nroot\n"})
	if f, complete := collectFTP(t, long); !complete || !f.RootDenied {
		t.Errorf("a long line hides none after it (denied %v, complete %v)", f.RootDenied, complete)
	}
	forced := collectFTPSettings(t, "ssl_enable=YES\nforce_local_logins_ssl=NO\n")
	if forced["force_local_logins_ssl"] != "NO" || forced["force_local_data_ssl"] != "YES" {
		t.Errorf("%+v", forced)
	}
}

func collectFTPSettings(t *testing.T, conf string) map[string]string {
	t.Helper()
	f, _ := collectFTP(t, vsftpd(conf, nil))
	out := map[string]string{}
	for k, v := range f.Settings {
		out[k] = v.Value
	}
	return out
}

func TestFTPBooleansAndAbsence(t *testing.T) {
	t.Parallel()
	f, _ := collectFTP(t, vsftpd("ssl_enable=yes\nanonymous_enable=0\n", nil))
	if f.Settings["ssl_enable"].Value != "YES" || f.Settings["anonymous_enable"].Value != "NO" || !f.Settings["ssl_enable"].Explicit {
		t.Errorf("%+v", f.Settings)
	}
	if f, complete := collectFTP(t, hostfs.NewMemFS()); f.Present || !complete {
		t.Errorf("%+v complete %v", f, complete)
	}
	m := vsftpd("x=y\n", nil).SetError("/etc/vsftpd.conf", fsErrPermission)
	if _, err := (ftpCollector{}).Collect(context.Background(), hostfs.NewTestHost(m, nil, false)); err == nil || !strings.Contains(err.Error(), "run vmsctl as root") {
		t.Errorf("err = %v", err)
	}
}

func FuzzVsftpdConfig(f *testing.F) {
	f.Add([]byte(loadTree(f, "rocky-9")["/etc/vsftpd/vsftpd.conf"]))
	f.Add([]byte("ftpd_banner=x\nbanner_file=/a\nuserlist_file=/b\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ftpCollector{}.Collect(context.Background(), hostfs.NewTestHost(vsftpd(string(data), nil), nil, false))
	})
}
