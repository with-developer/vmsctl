package collect_test

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/collect"
	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// The passwords of shares, also in the lines that have a mistake: a missing field, a blank in the options.
const plantedFstab = `UUID=11-22 / ext4 defaults 0 1
//PLANTEDSHAREUSER:PLANTEDSHAREPASSWORD@files.example/share /srv/share cifs credentials=/root/PLANTEDCREDENTIALS,password=PLANTEDFSTABPASSWORD,nodev 0 0
//files.example/lost /srv/lost user=alice,password=PLANTEDNOTYPE 0 0
//files.example/blank /srv/blank cifs user=alice, password=PLANTEDBLANK 0 0
https://alice:PLANTEDDAV@dav.example/ /srv/dav davfs PLANTEDDAVOPTION 0 0
alice:PLANTEDNFSUSER@nas.example:/export /srv/nfs nfs4 nosuid,PLANTEDNFSOPTION 0 0
LABEL=data /mnt/removable auto noauto,password=PLANTEDDISK 0 0
password=PLANTEDFIRST /tmp tmpfs password=PLANTEDTMP 0 0
PLANTEDONLY
`

// A host with secrets where they usually are: password hashes, private keys, tokens in the environment, the shell history,
// .netrc and a cron job, an SNMP community, a mail relay's password, a DNS key. Every secret carries the marker PLANTED.
func plantedHost() *hostfs.MemFS {
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nPLANTEDKEYMATERIAL0123456789\n-----END OPENSSH PRIVATE KEY-----\n"
	return hostfs.NewMemFS().
		AddFile("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nNAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n", 0o644, 0, 0).
		AddFile("/etc/hostname", "web-01\n", 0o644, 0, 0).
		AddFile("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nsvc:x:998:998::/var/lib/svc:/bin/sh\n", 0o644, 0, 0).
		AddFile("/etc/shadow", "root:$6$PLANTEDSALT$PLANTEDHASHroot0123456789:19000:0:99999:7:::\nalice:$y$j9T$PLANTEDSALT2$PLANTEDHASHalice:19000:1:90:7:::\nsvc:PLANTEDPLAINTEXT:19000:0:99999:7:::\nleft:!PLANTEDNOTE-20261225:19000:0:99999:7:::\n", 0o640, 0, 42).
		AddFile("/etc/gshadow", "root:PLANTEDGROUPHASH::\nshadow:*::\nalice:$6$PLANTEDGROUPSALT$PLANTEDGROUPalice:svc:PLANTEDGROUPMEMBER\nPLANTEDGROUPLINE:$6$PLANTED::\n", 0o640, 0, 42).
		AddFile("/etc/group", "root:x:0:\nshadow:x:42:\nsudo:x:27:alice\nalice:x:1000:\n", 0o644, 0, 0).
		AddFile("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nENCRYPT_METHOD SHA512\nUMASK 022\n", 0o644, 0, 0).
		AddFile("/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\nBanner /etc/issue.net\n", 0o600, 0, 0).
		AddFile("/etc/ssh/ssh_host_ed25519_key", key, 0o600, 0, 0).
		AddFile("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAAC3Nza host\n", 0o644, 0, 0).
		AddFile("/root/.ssh/id_ed25519", key, 0o600, 0, 0).
		AddFile("/root/.ssh/authorized_keys", "ssh-ed25519 AAAAC3Nza root@admin\n", 0o600, 0, 0).
		AddFile("/home/alice/.netrc", "machine api.example login alice password PLANTEDNETRC\n", 0o600, 1000, 1000).
		AddFile("/home/alice/.bash_history", "export GITHUB_TOKEN=PLANTEDHISTORY\nmysql -uroot -pPLANTEDMYSQL\n", 0o600, 1000, 1000).
		AddFile("/home/alice/.bashrc", "export AWS_SECRET_ACCESS_KEY=PLANTEDBASHRC\numask 022\n", 0o644, 1000, 1000).
		AddFile("/home/alice/.profile", "TMOUT=600\nexport API_TOKEN=PLANTEDPROFILE\n", 0o644, 1000, 1000).
		AddFile("/home/alice/.bash_aliases", "alias db='mysql -pPLANTEDALIAS'\n", 0o664, 1000, 1000). // its group: gshadow is read
		AddFile("/etc/environment", "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\nDB_PASSWORD=PLANTEDENVIRONMENT\n", 0o644, 0, 0).
		AddFile("/etc/profile", "export VAULT_TOKEN=PLANTEDETCPROFILE\numask 027\nTMOUT=600\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/proxy.sh", "export https_proxy=http://alice:PLANTEDPROXY@proxy.example:3128\n", 0o644, 0, 0).
		AddFile("/etc/bashrc", "export NPM_TOKEN=PLANTEDBASHRCSYSTEM\numask PLANTEDUMASK\numask 022\n", 0o644, 0, 0).
		AddFile("/etc/csh.cshrc", "setenv API_TOKEN PLANTEDCSHRC\numask 022\numask PLANTEDCSHUMASK\nsource /opt/$PLANTEDCSHNAME\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/site.csh", "setenv DB_URL postgres://alice:PLANTEDCSHURL@db.example/x\n", 0o644, 0, 0).
		AddFile("/etc/libuser.conf", "[defaults]\ncrypt_style = PLANTEDSTYLE\n[ldap]\npassword = PLANTEDLDAPPASSWORD\n[sasl]\nPLANTEDSASLLINE\n", 0o600, 0, 0).
		AddFile("/etc/security/faillock.conf", "dir = /var/log/faillock\n# PLANTEDFAILLOCKCOMMENT\nPLANTEDFAILLOCKLINE = PLANTEDFAILLOCKVALUE\n", 0o644, 0, 0).
		AddFile("/etc/systemd/logind.conf", "[Login]\nStopIdleSessionSec=PLANTEDTIME\n#PLANTEDLOGIND\n", 0o644, 0, 0).
		AddFile("/etc/crontab", "0 * * * * root curl -fsS -H 'Authorization: Bearer PLANTEDCRON' https://hooks.example/ping\n", 0o600, 0, 0).
		AddFile("/var/spool/cron/crontabs/alice", "*/5 * * * * /usr/bin/backup --password PLANTEDUSERCRON\n", 0o600, 1000, 1000).
		AddFile("/etc/snmp/snmpd.conf", "rocommunity PLANTEDCOMMUNITY default\nrwcommunity PLANTEDRWCOMMUNITY 10.0.0.0/8\n", 0o600, 0, 0).
		AddFile("/etc/default/snmpd", "SNMP_TOKEN=PLANTEDSNMPENVIRONMENT\nEXTRA='-Y \"rwcommunity PLANTEDCOMMUNITYVARIABLE\"'\n", 0o600, 0, 0).
		AddFile("/srv/homes/agent/.snmp/snmpd.conf", "rwcommunity PLANTEDCOMMUNITYHOME\ncreateUser bob SHA PLANTEDPASSPHRASEHOME\n", 0o600, 0, 0).
		AddFile("/srv/homes/agent/.snmp/snmp.conf", "defAuthPassphrase PLANTEDPASSPHRASEUSER\n", 0o600, 0, 0).
		AddFile("/usr/local/etc/snmp/snmpd.conf", "rwcommunity PLANTEDCOMMUNITYBUILT\ncreateUser carol SHA PLANTEDPASSPHRASEBUILT\nrocommunity public\n", 0o600, 0, 0).
		AddFile("/usr/local/etc/snmp/snmp.conf", "defCommunity PLANTEDCOMMUNITYCLIENT\ndefPrivPassphrase PLANTEDPASSPHRASECLIENT\n", 0o600, 0, 0).
		AddFile("/usr/local/sbin/snmpd", "\x7fELF", 0o755, 0, 0).
		AddFile("/root/agent.conf", "rocommunity PLANTEDCOMMUNITYFILE\n", 0o600, 0, 0).
		AddFile("/var/lib/snmp/snmpd.conf", "createUser alice SHA PLANTEDPASSPHRASE\nrocommunity PLANTEDCOMMUNITYSTATE\n", 0o600, 0, 0).
		AddFile("/etc/postfix/main.cf", "smtpd_banner = $myhostname ESMTP\nsmtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\nmynetworks = 127.0.0.0/8 /etc/postfix/networks cidr:/etc/postfix/networks\nrelay_domains = pgsql:PLANTEDTABLE inline:{x=PLANTEDINLINE} /etc/postfix/sasl_passwd\n", 0o644, 0, 0).
		AddFile("/etc/postfix/sasl_passwd", "[smtp.example]:587 alice:PLANTEDSASL\n", 0o600, 0, 0).
		AddFile("/etc/postfix/networks", "!PLANTEDNETWORK ${PLANTEDMACRO?x}\nPLANTEDTABLE:PLANTEDNAME /PLANTEDFILE cidr:/PLANTEDCIDR\n0.0.0.0/0\n", 0o644, 0, 0).
		AddFile("/etc/bind/named.conf", "key \"rndc-key\" { algorithm hmac-sha256; secret \"PLANTEDBINDKEY\"; };\noptions { allow-transfer { none; }; version \"none\"; };\n", 0o640, 0, 0).
		AddFile("/etc/rsyslog.conf", "*.* @@logs.example:6514\n$ActionSendStreamDriverAuthMode x509/name\n", 0o644, 0, 0).
		AddFile("/etc/vsftpd.conf", "anonymous_enable=NO\nrsa_private_key_file=/etc/ssl/private/PLANTEDKEYPATH-is-not-a-secret.key\n", 0o600, 0, 0).
		AddFile("/etc/ssl/private/server.key", key, 0o600, 0, 0).
		AddFile("/etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3 minlen=14\npassword [success=1 default=ignore] pam_unix.so obscure sha512 rounds=100000 secret=PLANTEDPAMUNIX\n", 0o644, 0, 0).
		AddFile("/etc/security/pwquality.conf", "minlen = 14\n", 0o644, 0, 0).
		AddFile("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n", 0o440, 0, 0).
		AddFile("/etc/docker/daemon.json", "{\"registry-mirrors\": [\"https://alice:PLANTEDDOCKER@mirror.example\"]}\n", 0o644, 0, 0).
		AddFile("/root/.docker/config.json", "{\"auths\": {\"ghcr.io\": {\"auth\": \"PLANTEDDOCKERAUTH\"}}}\n", 0o600, 0, 0).
		AddFile("/home/alice/.rhosts", "+ PLANTEDREMOTEUSER\nPLANTEDHOST PLANTEDREMOTEUSER\n", 0o600, 1000, 1000).
		AddFile("/etc/ufw/ufw.conf", "ENABLED=yes\n# PLANTEDUFWCOMMENT\n", 0o644, 0, 0).
		AddFile("/etc/default/ufw", "DEFAULT_INPUT_POLICY=PLANTEDUFWPOLICY\n", 0o644, 0, 0).
		AddFile("/lib/systemd/system/ufw.service", "[Service]\nExecStart=/usr/lib/ufw/ufw-init start\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/ufw.service", "/lib/systemd/system/ufw.service").
		AddFile("/etc/firewalld/firewalld.conf", "DefaultZone=public\n", 0o644, 0, 0).
		AddFile("/etc/firewalld/zones/public.xml", "<zone><description>PLANTEDZONE", 0o644, 0, 0).
		AddFile("/lib/systemd/system/firewalld.service", "[Service]\nExecStart=/usr/sbin/firewalld\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		// the services those secrets belong to start at boot, so that their checks read them
		AddFile("/lib/systemd/system/snmpd.service", "[Service]\nEnvironmentFile=/etc/default/snmpd\nExecStart=/usr/sbin/snmpd -f --rocommunity=PLANTEDCOMMUNITYOPTION $EXTRA -c /root/agent.conf\nEnvironment=HOME=/srv/homes/agent\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/snmpd.service", "/lib/systemd/system/snmpd.service").
		AddFile("/lib/systemd/system/agent2.service", "[Service]\nExecStart=/usr/local/sbin/snmpd -f\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/agent2.service", "/lib/systemd/system/agent2.service").
		AddFile("/lib/systemd/system/postfix.service", "[Service]\nExecStart=/usr/sbin/postfix start\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/postfix.service", "/lib/systemd/system/postfix.service").
		AddFile("/lib/systemd/system/ssh.service", "[Service]\nEnvironment=API_KEY=PLANTEDUNITENVIRONMENT\nEnvironmentFile=-/etc/default/ssh\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		AddFile("/etc/default/ssh", "SSHD_TOKEN=PLANTEDENVIRONMENTFILE\nSSHD_OPTS=\"-o PermitRootLogin=yes\"\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/ssh.service", "/lib/systemd/system/ssh.service").
		AddFile("/lib/systemd/system/named.service", "[Service]\nExecStart=/usr/sbin/named -f\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/named.service", "/lib/systemd/system/named.service").
		AddFile("/lib/systemd/system/named2.service", "[Service]\nEnvironmentFile=/etc/default/named2\nExecStart=/usr/sbin/named -f -c /srv/dns/site.conf -t /srv/jail\nExecStart=/usr/sbin/named -Y $TOKEN\n[Install]\nWantedBy=multi-user.target\n", 0o644, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/named2.service", "/lib/systemd/system/named2.service").
		AddFile("/etc/default/named2", "TOKEN=PLANTEDBINDOPTION\n", 0o644, 0, 0).
		AddFile("/srv/jail/srv/dns/site.conf", "include \"/etc/bind/x.key\"; zone \"open.example\" { type master; allow-update { any; }; allow-transfer { PLANTEDBINDACL; }; };\n", 0o644, 0, 0).
		AddFile("/srv/jail/etc/bind/x.key", "key \"x\" { algorithm hmac-sha256; secret \"PLANTEDBINDKEYJAIL\"; };\nsecret \"PLANTEDBINDKEYOPEN", 0o600, 0, 0).
		AddFile("/etc/fstab", plantedFstab, 0o644, 0, 0).
		AddFile("/etc/systemd/system/srv-team.mount", "[Mount]\nWhat=//PLANTEDUNITUSER:PLANTEDUNITPASSWORD@files.example/team\nWhere=/srv/team\nType=cifs password=PLANTEDUNITTYPE\nOptions=password=PLANTEDUNITOPTION,nosuid\n[Install]\nWantedBy=multi-user.target\n", 0o600, 0, 0).
		AddSymlink("/etc/systemd/system/multi-user.target.wants/srv-team.mount", "/etc/systemd/system/srv-team.mount").
		AddFile("/etc/systemd/system/srv-nfs.mount.d/o.conf", "[Mount]\nOptions=PLANTEDDROPIN,password=PLANTEDDROPINPASSWORD\n", 0o600, 0, 0)
}

// A whole scan of that host, with every built-in profile, carries none of them: not in the facts a check shows, not in a reason,
// not in the evidence (CLAUDE.md invariant 3, "No secrets out"). Collectors have their own tests; this one covers what they hand
// to every check at once, as a scan writes it.
func TestNoPlantedSecretInAScan(t *testing.T) {
	t.Parallel()
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for id := range content.Profiles {
		ids = append(ids, id)
	}
	res, err := e.Scan(context.Background(), hostfs.NewTestHost(plantedHost(), nil, false), engine.Options{Profiles: ids})
	if err != nil {
		t.Fatal(err)
	}
	doc := noPlanted(t, res)
	if len(res.Checks) < 100 {
		t.Fatalf("only %d checks ran", len(res.Checks))
	}
	// the checks that read the files with the secrets decided something: the files were read, not passed over
	decided := map[string]engine.Status{}
	for _, c := range res.Checks {
		decided[c.Ref] = c.Status
	}
	for _, ref := range []string{"accounts.password-hash-method", "accounts.session-timeout-set", "env.path-current-dir", "files.cron-commands", "ssh.permit-root-login",
		"files.rhosts-homes", "firewall.enabled", "services.snmp-community-strong", "services.postfix-no-vrfy", "services.bind-restrict-update"} {
		if st := decided[ref]; st != engine.StatusPass && st != engine.StatusFail {
			t.Errorf("%s is %q: the scan did not read what it was to be tested on", ref, st)
		}
	}
	if !strings.Contains(doc, "writable by svc, a name of /etc/gshadow") {
		t.Error("/etc/gshadow was not read")
	}
	for _, file := range []string{"/srv/homes/agent/.snmp/snmpd.conf", "/usr/local/etc/snmp/snmpd.conf", "/srv/jail/srv/dns/site.conf"} {
		if !strings.Contains(doc, file+":1") {
			t.Errorf("%s was not read", file)
		}
	}
}

// The profiles for one system only have checks that the host above does not run: the same secrets on Enterprise Linux 9, and a program for core
// dumps with a token in its arguments.
func TestNoPlantedSecretInASTIGScan(t *testing.T) {
	t.Parallel()
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	stig := []string{"stig-rhel9"}
	planted, err := os.ReadFile("testdata/desktop/db/planted")
	if err != nil {
		t.Fatal(err)
	}
	const shares = "1 0 253:0 / / rw - ext4 /dev/sda1 rw\n" +
		"2 1 0:50 / /srv/share rw - cifs //files.example/share rw,username=PLANTEDLIVEUSER,password=PLANTEDLIVE\n" +
		"3 1 0:51 / /srv/nfs rw,nosuid - nfs4 PLANTEDLIVESERVER:/export rw,addr=PLANTEDLIVEADDRESS\n" +
		"4 1 0:52 / /tmp rw - tmpfs PLANTEDLIVESOURCE rw,PLANTEDLIVEOPTION\n"
	for _, live := range []bool{false, true} {
		rsyslogConf := "module(load=\"imtcp\" StreamDriver.KeyFile=\"PLANTEDRSYSLOGKEY\")\n*.* :ommysql:db.example,Syslog,rsyslog,PLANTEDRSYSLOGDB\ninclude(text=`echo PLANTEDRSYSLOGTEXT`)\n"
		if !live { // one that can be followed to its end
			rsyslogConf = "module(load=\"imtcp\" StreamDriver.KeyFile=\"PLANTEDRSYSLOGKEY\")\n$ModLoad imuxsock\nif $msg contains 'PLANTEDRSYSLOGFILTER' then :ommysql:db.example,Syslog,rsyslog,PLANTEDRSYSLOGDB\n" +
				"action(type=\"omelasticsearch\" server=\"PLANTEDRSYSLOGSERVER\" pwd=\"PLANTEDRSYSLOGPASSWORD\")\nauth.* @@PLANTEDRSYSLOGHOST:6514\ncron.* /var/log/PLANTEDRSYSLOGPATH\n$DefaultNetstreamDriver PLANTEDRSYSLOGDRIVER\n"
		}
		host := plantedHost().AddFile("/etc/os-release", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\nNAME=\"Rocky Linux\"\n", 0o644, 0, 0).
			AddFile("/proc/self/mountinfo", shares, 0o444, 0, 0).AddFile("/proc/1/mountinfo", shares, 0o444, 0, 0).
			AddFile("/etc/crypto-policies/config", "FIPS PLANTEDPOLICY\n", 0o644, 0, 0).
			AddFile("/etc/crypto-policies/state/current", "PLANTEDAPPLIED=x\n", 0o644, 0, 0).
			AddFile("/etc/crypto-policies/state/CURRENT.pol", "# Policy PLANTED\nhash = PLANTED/HASH SHA1\n", 0o644, 0, 0).
			AddFile("/usr/share/crypto-policies/FIPS/openssh.txt", "Ciphers aes256-ctr PLANTEDCIPHER\nMACs PLANTED\"MAC\n", 0o644, 0, 0).
			AddSymlink("/etc/crypto-policies/back-ends/openssh.config", "/usr/share/crypto-policies/FIPS/openssh.txt").
			AddFile("/etc/pki/tls/openssl.cnf", "openssl_conf = $PLANTEDVARIABLE\ninput_password = PLANTEDOPENSSL\n.include = /etc/crypto-policies/back-ends/opensslcnf.config\n", 0o644, 0, 0).
			AddFile("/usr/libexec/ipsec/pluto", "", 0o755, 0, 0).AddFile("/etc/ipsec.conf", "conn x\n authby=secret # PLANTEDTUNNEL\ninclude PLANTEDINCLUDE\n", 0o644, 0, 0).
			AddFile("/usr/sbin/gdm", "", 0o755, 0, 0).AddFile("/etc/gdm/custom.conf", "[daemon]\nAutomaticLoginEnable=PLANTEDLOGIN\n", 0o644, 0, 0).AddFile("/etc/dconf/profile/user", "user-db:user\nsystem-db:local\n", 0o644, 0, 0).
			AddFile("/etc/dconf/db/local", string(planted), 0o644, 0, 0).
			AddFile("/etc/rsyslog.conf", rsyslogConf, 0o644, 0, 0).
			AddFile("/etc/chrony.conf", "server time.example key 7 # PLANTEDTIME\nport PLANTEDPORT\ncmdport 0 PLANTEDCOMMENT\nserver PLANTEDTIMEKEY/x\n", 0o644, 0, 0).
			AddFile("/usr/bin/dnf", "", 0o755, 0, 0).
			AddFile("/etc/dnf/dnf.conf", "[main]\ngpgcheck=PLANTEDBOOLEAN\nproxy=http://PLANTEDPROXYUSER:PLANTEDPROXY@proxy.example\nproxy_username=PLANTEDPROXYNAME\nproxy_password=PLANTEDPROXYPASSWORD\n", 0o600, 0, 0).
			AddFile("/etc/yum.repos.d/own.repo", "[own]\nbaseurl=https://PLANTEDREPOUSER:PLANTEDREPO@packages.example/\nusername=PLANTEDREPONAME\npassword=PLANTEDREPOPASSWORD\ngpgcheck=PLANTEDREPOCHECK\n[PLANTED token]\n", 0o600, 0, 0).
			AddFile("/etc/yum.repos.d/bad.repo", "[bad]\nPLANTEDREPOLINE\n", 0o600, 0, 0).
			AddFile("/etc/aliases", "postmaster: \"|/usr/bin/x --token=PLANTEDALIASCOMMAND\"\nroot: PLANTEDALIASADDRESS\n", 0o644, 0, 0).
			AddFile("/usr/sbin/NetworkManager", "", 0o755, 0, 0).AddFile("/etc/NetworkManager/NetworkManager.conf", "[main]\ndns=PLANTEDDNS\n[global-dns-domain-*]\nservers=PLANTEDSERVER\n", 0o600, 0, 0).
			AddFile("/etc/resolv.conf", "search PLANTEDDOMAIN\nnameserver PLANTEDNAMESERVER\n", 0o644, 0, 0).
			AddFile("/usr/lib/systemd/system/emergency.service", "[Service]\nExecStart=/usr/bin/shell --token=PLANTEDRECOVERY\n", 0o644, 0, 0).
			AddFile("/usr/lib/systemd/system/rescue.service", "[Service]\nEnvironment=TOKEN=PLANTEDRESCUE\nExecStart=/usr/sbin/sulogin\n", 0o644, 0, 0).
			AddFile("/usr/bin/x", "PLANTEDPROGRAM", 0o777, 1000, 1000).
			AddFile("/etc/default/useradd", "INACTIVE=PLANTEDDAYS\n", 0o644, 0, 0).
			AddFile("/etc/pam.d/system-auth", "auth required pam_faillock.so preauth dir=PLANTEDPAMDIR\nauth sufficient pam_unix.so nullok secret=PLANTEDPAMSECRET\nauth sufficient pam_ldap.so bindpw=PLANTEDPAMBIND\nauth required pam_faillock.so authfail\nauth required pam_deny.so\naccount required pam_faillock.so\npassword sufficient pam_unix.so sha512 rounds=PLANTEDPAMROUNDS\n", 0o600, 0, 0).
			AddFile("/etc/pam.d/password-auth", "auth required pam_exec.so /usr/bin/x --token=PLANTEDPAMEXEC\nauth [PLANTEDPAMCONTROL] pam_unix.so\npassword requisite pam_pwquality.so retry=PLANTEDPAMRETRY\npassword sufficient pam_unix.so sha512 rounds=5000 # PLANTEDPAMCOMMENT\n", 0o600, 0, 0).
			AddFile("/etc/security/pwquality.conf", "retry = 9\nbadwords = PLANTEDPAMWORD\nPLANTEDPAMLINE\n", 0o600, 0, 0).AddFile("/usr/lib64/libpwquality.so.1", "retry\x00badwords\x00enforcing\x00", 0o755, 0, 0).
			AddFile("/home/alice/.bash_profile", "TOKEN=PLANTEDTOKEN PATH=/opt/tool/bin:$PATH\nexport PATH=$PATH:PLANTEDDIRECTORY\nPATH=/opt/$(vault read PLANTEDVAULT):$PATH\n", 0o600, 1000, 1000).
			AddFile("/home/alice/.zshrc", "umask PLANTEDMASK\npath=(/opt/\"PLANTED LIST\" $path)\n", 0o600, 1000, 1000).
			AddFile("/home/alice/.login", "umask 'PLANTEDLOGINMASK'\nsetenv PATH /opt/x?PLANTEDSETENV\n", 0o600, 1000, 1000)
		res, err := e.Scan(context.Background(), hostfs.NewTestHost(host, nil, live), engine.Options{Profiles: stig})
		if err != nil {
			t.Fatal(err)
		}
		doc := noPlanted(t, res)
		want := []string{"own: gpgcheck is not a boolean (/etc/yum.repos.d/own.repo:5)", "/etc/yum.repos.d/bad.repo has a line that dnf does not take", "/etc/dnf/dnf.conf:2", "another address than root", "/etc/NetworkManager/NetworkManager.conf:2", "smtpd_client_restrictions is not set",
			"the line `server` (/etc/chrony.conf:1): it has an option that chronyd does not know", "/srv/nfs (nfs4) is set up in /etc/systemd/system/srv-nfs.mount.d/o.conf:2 without nodev", "/mnt/removable (/etc/fstab:7) without noexec",
			"/etc/ipsec.conf does not include it", "openssl_conf has a variable", "another value (/etc/crypto-policies/config)", "/usr/bin/x (mode 0777)", "imtcp at /etc/rsyslog.conf:1", "/etc/chrony.conf:2", "/etc/chrony.conf:3", "another program than sulogin", "/usr/lib/systemd/system/rescue.service:3", `AutomaticLoginEnable = \"another value\" (explicit)`,
			"/home/alice/.bashrc:2 sets the umask 022", "/home/alice/.bash_profile:1 adds /opt/tool/bin to PATH", "/home/alice/.bash_profile:2 adds a directory to PATH that is looked up in the current one", "/home/alice/.bashrc (0644", "/etc/default/useradd:1: useradd does not take the value",
			"alice has a password hash of another method (yescrypt)",
			"/etc/pam.d/system-auth:2", "/etc/pam.d/system-auth has no password line of pam_pwquality.so", `= \"other\" (explicit)`, "/etc/pam.d/password-auth:2: malformed rule", "/etc/security/pwquality.conf:1"}
		if live {
			want = append(want, "/srv/nfs (nfs4) is mounted now without nodev", "tmpfs is mounted at /tmp now without nodev", "/etc/rsyslog.conf:3: an include that vmsctl does not follow")
		} else {
			want = append(want, "/etc/fstab:8 mounts it without nodev", "/etc/rsyslog.conf:5 (nothing is sent: its network stream driver")
		}
		for _, w := range want {
			if !strings.Contains(doc, w) {
				t.Errorf("live %v: %q is not in the result", live, w)
			}
		}
	}
	for id, osRelease := range map[string]string{
		"stig-rhel9":      "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\nNAME=\"Rocky Linux\"\n",
		"stig-ubuntu2204": "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\nNAME=\"Ubuntu\"\n",
	} {
		host := plantedHost().
			AddFile("/etc/os-release", osRelease, 0o644, 0, 0).
			AddFile("/etc/sysctl.d/50-crash.conf", "kernel.core_pattern = |/usr/local/bin/report --token=PLANTEDCORE %p\n", 0o644, 0, 0)
		res, err := e.Scan(context.Background(), hostfs.NewTestHost(host, nil, false), engine.Options{Profiles: []string{id}})
		if err != nil {
			t.Fatal(err)
		}
		doc := noPlanted(t, res)
		if id == "stig-rhel9" {
			if !strings.Contains(doc, "|/usr/local/bin/report") {
				t.Error("the program for core dumps was not looked at")
			}
			// The same line with the mistakes and spellings that a file can have.
			for _, line := range []string{
				`kernel.core_pattern = "|/usr/local/bin/report --token=PLANTEDCORE"`,
				`kernel.core_pattern = '|/usr/local/bin/report --token=PLANTEDCORE'`,
				`kernel.core_pattern = "| /usr/local/bin/report --token=PLANTEDCORE"`,
				`kernel.core_pattern = | /usr/local/bin/report --token=PLANTEDCORE`,
				`kernel.core_pattern = =|/usr/local/bin/report --token=PLANTEDCORE`,
				`kernel.core_pattern = = |/usr/local/bin/report --token=PLANTEDCORE`,
				`kernel.core_pattern = core --token=PLANTEDCORE`,
				`-kernel.core_pattern = "|/usr/local/bin/report --token=PLANTEDCORE"`,
				`kernel/core_pattern = "|/usr/local/bin/report --token=PLANTEDCORE"`,
				`kernel.core_* = "|/usr/local/bin/report --token=PLANTEDCORE"`,
			} {
				host.AddFile("/etc/sysctl.d/50-crash.conf", line+"\n", 0o644, 0, 0)
				again, err := e.Scan(context.Background(), hostfs.NewTestHost(host, nil, false), engine.Options{Profiles: []string{id}})
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(noPlanted(t, again), "50-crash.conf:1") {
					t.Errorf("%s: the line was not looked at", line)
				}
			}
		}
		ran := 0
		for _, c := range res.Checks {
			if c.Status != engine.StatusNotApplicable {
				ran++
			}
		}
		if ran < 40 {
			t.Errorf("%s: only %d checks ran", id, ran)
		}
	}
}

// The messages of the commands quote the files that they read: a file of sshd_config.d can be a link to one with a secret.
func TestNoPlantedSecretOfACommand(t *testing.T) {
	t.Parallel()
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	const file = "/etc/ssh/sshd_config.d/01-x.conf"
	sshd := hostfs.Recorded{ExitCode: 255, Stderr: file + " line 1: no argument after keyword \"PLANTEDWORD\"\r\n"}
	notReady := hostfs.Recorded{ExitCode: 255, Stderr: "Missing privilege separation directory: /run/sshd\r\n"}
	lport := hostfs.Recorded{ExitCode: 255, Stderr: "'Match LocalPort' in configuration but 'lport' not in connection test specification.\r\n"}
	for name, tt := range map[string]struct {
		runner hostfs.RecordedRunner
		want   []string
	}{
		"sshd -T": {hostfs.RecordedRunner{"sshd -T": sshd, "systemctl list-units": {ExitCode: 1, Stderr: "Failed to list units: PLANTEDUNIT\n"}},
			[]string{"sshd -T exited with 255: " + file + " line 1: no argument after a keyword", "systemctl list-units exited with 1: failed to list units"}},
		"sshd -G": {hostfs.RecordedRunner{"sshd -T": notReady, "sshd -G": sshd, "systemctl list-units": {Stdout: "PLANTEDLINE PLANTEDDESCRIPTION\n"}},
			[]string{"sshd -G exited with 255: " + file + " line 1", "systemctl list-units: line 1 is not one of a unit"}},
		"with a port": {hostfs.RecordedRunner{"sshd -T": lport, "sshd -T -C lport=1": sshd}, []string{"sshd -T -C lport=1 exited with 255: " + file + " line 1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var ids []string
			for id := range content.Profiles {
				ids = append(ids, id)
			}
			h := hostfs.NewTestHost(plantedHost().AddDir("/run/systemd/system", 0o755, 0, 0), tt.runner, true)
			res, err := e.Scan(context.Background(), h, engine.Options{Profiles: ids})
			if err != nil {
				t.Fatal(err)
			}
			doc := noPlanted(t, res)
			for _, want := range tt.want {
				if !strings.Contains(doc, want) {
					t.Errorf("the result does not say %q", want)
				}
			}
		})
	}
}

// noPlanted reports the planted secrets in a result, and returns it as JSON.
func noPlanted(t *testing.T, res *engine.Result) string {
	t.Helper()
	doc, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range plantedIn(doc) {
		t.Errorf("a planted secret is in the result: %s", m)
	}
	return string(doc)
}

var plantedRe = regexp.MustCompile(`(?i)PLANTED[A-Z]*(?:-is-not-a-secret)?`)

// plantedIn returns the planted secrets in a document, each with what is around it. The expression has the marker only: with the text
// around it in the expression, one search of a result took ten seconds under the race detector.
func plantedIn(doc []byte) (found []string) {
	for _, at := range plantedRe.FindAllIndex(doc, -1) {
		// the key file's path names it; the path is not a secret, its content is
		if string(doc[at[0]:at[1]]) != "PLANTEDKEYPATH-is-not-a-secret" {
			found = append(found, string(doc[max(0, at[0]-60):min(len(doc), at[1]+30)]))
		}
	}
	return found
}

// The tests above find nothing, so what they look with is tested here.
func TestPlantedSecretsAreFound(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		text string
		want []string // a part of each
	}{
		"none":                         {"a plan, planned and a plant", nil},
		"one":                          {"token=PLANTEDTOKEN", []string{"token=PLANTEDTOKEN"}},
		"the marker alone":             {"PLANTED", []string{"PLANTED"}},
		"lower case":                   {"password planteddisk", []string{"planteddisk"}},
		"mixed case":                   {"PlantedKey", []string{"PlantedKey"}},
		"in a word":                    {"xPLANTEDx1", []string{"xPLANTEDx1"}},
		"escaped by JSON":              {"\"PLANTEDQUOTED\"\n<PLANTEDTAG>\t\\PLANTEDBACKSLASH", []string{`\"PLANTEDQUOTED\"`, `PLANTEDTAG`, `\\PLANTEDBACKSLASH`}},
		"beside other letters":         {"비밀PLANTEDKOREAN암호", []string{"PLANTEDKOREAN"}},
		"several beside each other":    {"PLANTEDUSER:PLANTEDPASSWORD@PLANTEDHOST", []string{"PLANTEDUSER", "PLANTEDPASSWORD", "PLANTEDHOST"}},
		"the path that names one":      {"/etc/PLANTEDKEYPATH-is-not-a-secret", nil},
		"a secret beside that path":    {"/etc/PLANTEDKEYPATH-is-not-a-secret PLANTEDKEY", []string{"PLANTEDKEY"}},
		"a secret before that path":    {"PLANTEDKEY /etc/PLANTEDKEYPATH-is-not-a-secret", []string{"PLANTEDKEY"}},
		"a longer name than that path": {"PLANTEDKEYPATHS-is-not-a-secret", []string{"PLANTEDKEYPATHS"}},
	} {
		// a result of the size of a real one, with the text where a check shows what it found
		res := &engine.Result{Checks: []engine.CheckResult{{Reason: strings.Repeat("x ", 50000)}, {Reason: tc.text}, {Reason: strings.Repeat("y ", 50000)}}}
		doc, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		got := plantedIn(doc)
		if len(got) != len(tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
			continue
		}
		for i, want := range tc.want {
			if !strings.Contains(got[i], want) {
				t.Errorf("%s: %q, want %q", name, got[i], want)
			}
		}
	}
}

// The password in the configuration of SSSD, in every place and with the mistakes that a file can have, and words in the one of OpenSC.
func TestNoPlantedSecretOfSSSDInAScan(t *testing.T) {
	t.Parallel()
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	const (
		conf = "[sssd]\nservices = nss, pam\ndomains = corp\n[domain/corp]\nid_provider = ad\nldap_default_authtok = PLANTEDAUTHTOK\n[pam]\npam_cert_auth = True\n"
		good = "card_drivers = cac;"
	)
	for _, tt := range []struct{ conf, snippet, opensc, want string }{
		{conf, "", good, "asked by login at /etc/pam.d/login:1"},
		{conf, "[domain/corp]\ncache_credentials = true\n", "card_drivers = PLANTEDDRIVER;", "/etc/sssd/conf.d/a.conf:2"},
		{conf + "PLANTEDLINE\n", "", "PLANTEDWORD PLANTEDNAME PLANTEDBLOCK {", "line 9 is neither a section nor a setting"},
		{conf, "PLANTEDLINE\n", "= PLANTEDVALUE;", "SSSD does not use /etc/sssd/conf.d/a.conf: line 1 is neither"},
		{conf + "[PLANTEDSECTION\n", "", good, "line 9 has a section without a ]"},
		{conf + "[domain/PLANTED,SECTION]\n", "", good, "/etc/sssd/sssd.conf:9: the name of the section"},
		{conf + "PLANTED,KEY = PLANTEDVALUE\n", "", good, "/etc/sssd/sssd.conf:9: the name of the setting"},
		{conf + "/* PLANTEDCOMMENT\n", "", good, "a comment that begins with /* does not end"},
		{conf + "x = PLANTEDBYTES\xff\n", "", good, "not text in UTF-8"},
		{"PLANTEDKEY = PLANTEDVALUE\n" + conf, "", good, "/etc/sssd/sssd.conf:9"},
		{strings.Replace(conf, "domains = corp", "domains = PLANTEDDOMAIN", 1), "", good, "no domain is turned on"},
		{strings.Replace(conf, "domains = corp", "domains = PLANTEDDOMAIN, planteddomain", 1), "", good, "has one twice"},
		{strings.Replace(conf, "= ad", "= PLANTEDPROVIDER", 1), "", good, "id_provider of a domain is none"},
		{strings.Replace(conf, "nss, pam", "PLANTEDSERVICE", 1), "", good, "one that SSSD does not know"},
		{strings.Replace(conf, "= True", "= PLANTEDBOOLEAN", 1), "", good, "neither true nor false"},
		{conf + "pam_p11_allowed_services = PLANTEDSERVICE\n", "", good, "an entry without + or -"},
		{conf + "pam_p11_allowed_services = +PLANTEDSERVICE, -login\n", "", good, "no PAM rule of a login"},
		{conf, "[domain/corp]\nauth_provider = PLANTEDPROVIDER\n", good, "auth_provider of a domain is none"},
		{conf, "[domain/corp]\nauth_provider = none\nlocal_auth_policy = PLANTEDPOLICY\n", good, "no domain in use takes cards"},
		{conf, "[pam]\npam_app_services = PLANTEDSERVICE\n", good, "does not follow pam_app_services"},
		{conf, "[pam]\np11_child_timeout = PLANTEDTIME\n", good, "p11_child_timeout is not a plain number"},
		{conf, "[domain/corp]\ndomain_type = PLANTEDTYPE\n", good, "a domain_type other than posix"},
		{conf, "[sssd]\nuser = PLANTEDUSER\n", good, "user of [sssd]"},
		{conf, "[sssd]\nconfig_file_version = PLANTEDVERSION\n", good, "config_file_version is not 2"},
		{conf, "[sssd]\ncertificate_verification = ocsp_dgst=sha512, ocsp_default_responder=http://PLANTEDUSER:PLANTEDPASSWORD@x\n", good, "/etc/sssd/conf.d/a.conf:2"},
		{conf, "[sssd]\ncertificate_verification = PLANTEDOPTION\n", good, "that vmsctl does not know"},
		{conf, "[pam]\npam_cert_verification = PLANTEDOPTION\n", good, "that vmsctl does not know"},
		{conf, "[pam]\noffline_credentials_expiration = PLANTEDDAYS\n[domain/corp]\ncache_credentials = PLANTEDCACHE\n", good, "not a plain number"},
		{conf, "[certmap/corp/PLANTEDRULE]\nmatchrule = PLANTEDMATCH\n", good, "SSSD refuses the rule"},
		{conf, "[certmap/corp/PLANTEDRULE]\nmatchrule = <PLANTEDPART>PLANTEDMATCH\nmaprule = PLANTEDMAP\n", good, "whether SSSD takes the matchrule"},
		{conf, "[certmap/corp/PLANTEDRULE]\nmatchrule = <SAN>x\nmaprule = PLANTEDMAP\n", good, "whether SSSD takes the maprule"},
		{conf, "[certmap/PLANTEDDOMAIN/PLANTEDRULE]\n", good, "for a domain that SSSD does not use"},
		{conf, "[certmap/PLANTEDDOMAIN]\n", good, "is not that of a domain and a rule"},
	} {
		host := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=rocky\nVERSION_ID=\"9.6\"\nNAME=\"Rocky Linux\"\n", 0o644, 0, 0).
			AddFile("/usr/sbin/sssd", "", 0o755, 0, 0).AddFile("/usr/bin/opensc-tool", "", 0o755, 0, 0).
			AddFile("/etc/pam.d/login", "auth sufficient pam_sss.so try_cert_auth\n", 0o644, 0, 0).
			AddFile("/etc/sssd/sssd.conf", tt.conf, 0o600, 0, 0).AddFile("/etc/sssd/sssd.conf~", conf, 0o600, 0, 0).
			AddFile("/etc/opensc.conf", "app default {\n"+tt.opensc+"\n}\n", 0o644, 0, 0)
		if tt.snippet != "" {
			host.AddFile("/etc/sssd/conf.d/a.conf", tt.snippet, 0o600, 0, 0)
		}
		res, err := e.Scan(context.Background(), hostfs.NewTestHost(host, nil, false), engine.Options{Profiles: []string{"stig-rhel9"}})
		if err != nil {
			t.Fatal(err)
		}
		doc := noPlanted(t, res)
		if want, _ := json.Marshal(tt.want); !strings.Contains(doc, strings.Trim(string(want), `"`)) {
			t.Errorf("%q %q: the result does not have %q", tt.conf, tt.snippet, tt.want)
		}
	}
}
