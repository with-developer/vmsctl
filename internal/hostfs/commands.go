package hostfs

// The commands vmsctl may run. Collectors pick from this list; they can
// never supply a program or an argument themselves (ADR 0004).
var (
	// SSHDConfigTest prints the OpenSSH server's effective configuration.
	SSHDConfigTest = newCommand("sshd -T", sshdPaths, "-T")
	// SSHDConfigTestPort prints it as for a connection to port 1 whose user
	// and addresses are not known: a configuration with a Match block for a
	// port is not printed without one.
	SSHDConfigTestPort = newCommand("sshd -T -C lport=1", sshdPaths, "-T", "-C", "lport=1")
	// SSHDConfigPrint prints the same without the host keys and the run
	// directory that sshd -T wants (OpenSSH 9.3 and later).
	SSHDConfigPrint = newCommand("sshd -G", sshdPaths, "-G")
	// SystemctlListUnits lists the units systemd has loaded, with their
	// active and sub-states, one per line.
	SystemctlListUnits = newCommand("systemctl list-units", []string{"/usr/bin/systemctl", "/bin/systemctl"},
		"list-units", "--all", "--plain", "--no-legend", "--no-pager", "--full")
)

var sshdPaths = []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"}
