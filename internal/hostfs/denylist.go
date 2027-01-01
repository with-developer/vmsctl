package hostfs

import (
	"path"
	"strings"
)

// Contents of these files are never read through FS.ReadFile: they hold
// password hashes, private keys, credentials or other secrets (ADR 0004).
// Their metadata (owner, mode) can still be checked. Collectors that need a
// non-secret fact from one of them (e.g. password aging from /etc/shadow) use
// a dedicated parser in this package that never returns the secret fields.
var (
	// Absolute path patterns (path.Match syntax).
	deniedPaths = []string{
		"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
		"/etc/security/opasswd", "/etc/tcb/*/shadow*",
		"/etc/ssh/ssh_host_*_key",
		"/etc/ssl/private/*", "/etc/pki/*/private/*",
		"/etc/krb5.keytab", "/etc/*.secret",
		"/etc/NetworkManager/system-connections/*", "/etc/wpa_supplicant/*.conf", "/etc/wpa_supplicant.conf", "/etc/netplan/*.yaml",
		"/etc/samba/smbpasswd", "/var/lib/samba/private/*", "/etc/postfix/sasl_passwd*", "/etc/postfix/sasl/*", "/etc/davfs2/secrets",
		"/etc/docker/key.json", "/etc/openvpn/*pass*", "/etc/openvpn/auth*",
		"/etc/ssl/private/*/*", "/etc/letsencrypt/archive/*/*", "/etc/letsencrypt/live/*/*",
		"/etc/wireguard/*", "/etc/ipsec.secrets", "/etc/ipsec.d/private/*", "/etc/ppp/*-secrets",
		"/etc/ssmtp/ssmtp.conf", "/etc/msmtprc", "/etc/exim4/passwd.client", "/etc/mail/authinfo*", "/etc/fetchmailrc",
		"/etc/nslcd.conf", "/etc/pam_ldap.conf", "/etc/libnss-ldap.conf", "/etc/pam_radius_auth.conf", "/etc/rsyncd.secrets",
		"/etc/chrony.keys", "/etc/chrony/chrony.keys", "/etc/ntp.keys", "/etc/ntp/keys", "/etc/iscsi/iscsid.conf",
		"/etc/iscsi/nodes/*/*", "/etc/iscsi/nodes/*/*/*", "/var/lib/iscsi/nodes/*/*", "/var/lib/iscsi/nodes/*/*/*",
		"/etc/apt/auth.conf", "/etc/apt/auth.conf.d/*", "/etc/pgbouncer/userlist.txt", "/etc/ceph/*.keyring",
		"/etc/rancher/*/*.yaml", "/etc/rancher/*/config.yaml.d/*", "/etc/rancher/node/password",
		"/etc/mysql/debian.cnf", "/etc/kubernetes/*.conf", "/etc/kubernetes/pki/*", "/etc/kubernetes/pki/*/*",
		"/boot/grub/user.cfg", "/boot/grub2/user.cfg",
		"/var/lib/cloud/instance/user-data*",
		"/run/credentials/*", "/run/credentials/*/*",
		// Process internals: environments and command lines hold secrets, and
		// reading /proc/kmsg would steal kernel log lines from the system.
		"/proc/*/environ", "/proc/*/cmdline", "/proc/*/mem", "/proc/*/auxv",
		"/proc/*/task/*/environ", "/proc/*/task/*/cmdline", "/proc/*/task/*/mem", "/proc/*/task/*/auxv",
		"/proc/kcore", "/proc/kmsg", "/proc/kallsyms",
	}
	// Path prefixes whose files are denied: reading tracing pipes consumes
	// data other tools are waiting for, and debugfs exposes kernel internals. SSSD keeps
	// passwords, also those of cached logins, below its two directories.
	deniedPrefixes = []string{"/sys/kernel/debug/", "/sys/kernel/tracing/", "/var/lib/sss/secrets/", "/var/lib/sss/db/"}
	// File names denied in any directory (e.g. copies of shadow inside
	// container root filesystems).
	deniedNames = []string{
		"shadow", "shadow-", "gshadow", "gshadow-", "opasswd",
		".*_history", ".my.cnf", ".pgpass", ".netrc", ".git-credentials", ".vault-token",
		".mylogin.cnf", ".smbcredentials", ".htpasswd", ".msmtprc", ".fetchmailrc", ".npmrc", ".pypirc", ".s3cfg", ".boto",
		"*.keytab", "*.key", "*.p12", "*.pfx", "*.jks", "*.ppk", "*.kdbx", "*privkey*.pem",
	}
	// Directory names whose files are denied, wherever the directory is.
	deniedDirs = []string{".ssh", ".gnupg", "legacy_credentials"}
	// "<dir>/<file>" pairs (path.Match syntax) denied wherever they appear.
	deniedPairs = []string{
		".docker/config.json", "containers/auth.json", ".aws/credentials", ".kube/config", "gh/hosts.yml",
		".azure/*.json", "gcloud/*.db", "gcloud/*credentials.json", ".cargo/credentials*", "rclone/rclone.conf",
		"msmtp/config", ".terraform.d/credentials*.json",
	}
)

// identityPaths are stat'ed when a host is opened; ReadFile refuses any file
// with the same device and inode, so a symlink or hard link elsewhere cannot
// be used to read them.
var identityPaths = []string{
	"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/security/opasswd",
	SSSDConf,
}

// secret says why a file is on the denylist.
type secret uint8

const (
	// snmpSecret is a configuration file of net-snmp, which only its parser reads (ReadSNMPConfig).
	snmpSecret secret = 1 << iota
	// bindSecret is a configuration file of BIND, which only its parser reads (ReadBindConfig).
	bindSecret
	// fstabSecret is /etc/fstab, which only its parser reads (ReadFstab).
	fstabSecret
	// sssdSecret is a file of the configuration of SSSD, which only its parser reads (ReadSSSDConfig).
	sssdSecret
	// otherSecret is any other file of the denylist.
	otherSecret

	anySecret = snmpSecret | bindSecret | fstabSecret | sssdSecret | otherSecret
)

// secretKind returns why the contents of the file at name must not be read, 0 when they may.
func secretKind(name string) (kind secret) {
	if snmpFile(name) {
		kind |= snmpSecret
	}
	if name == Fstab {
		kind |= fstabSecret
	}
	if sssdFile(name) {
		kind |= sssdSecret
	}
	switch {
	case bindFile(name):
		kind |= bindSecret
		if !strings.HasSuffix(name, ".key") && denied(name) { // a key of BIND is one for its name alone
			kind |= otherSecret
		}
	case denied(name):
		kind |= otherSecret
	}
	return kind
}

// denied reports whether the file at name is on the lists above.
func denied(name string) bool {
	for _, p := range deniedPaths {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	for _, p := range deniedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	base := path.Base(name)
	for _, p := range deniedNames {
		if ok, _ := path.Match(p, base); ok {
			return true
		}
	}
	dirs := strings.Split(strings.Trim(path.Dir(name), "/"), "/")
	for _, d := range dirs {
		for _, p := range deniedDirs {
			if d == p {
				return true
			}
		}
	}
	pair := path.Base(path.Dir(name)) + "/" + base
	for _, p := range deniedPairs {
		if ok, _ := path.Match(p, pair); ok {
			return true
		}
	}
	return false
}
