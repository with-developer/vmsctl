package collect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// CryptoPolicy are the `crypto_policy` facts: whether the kernel runs in FIPS mode, and what the system-wide crypto policy of Enterprise Linux
// (/etc/crypto-policies, update-crypto-policies(8)) allows. vmsctl reads the files and does not run update-crypto-policies, whose --check writes into a
// temporary directory. BIND is in the facts `bind`.
type CryptoPolicy struct {
	// Settings has fips_enabled, policy and applied. fips_enabled is crypto.fips_enabled of the running kernel: "1" when it is in FIPS mode; it is not determined for a mounted
	// root, and not there for a container image. policy is the policy that is configured, as update-crypto-policies --show prints it: FIPS, or with its subpolicies
	// FIPS:OSPP. applied is the policy that the files of the programs were last made from (state/current).
	Settings map[string]facts.Setting `json:"settings"`
	// Hashes are the hash algorithms that the policy allows for all programs (the line "hash" of state/CURRENT.pol).
	Hashes []string `json:"hashes"`
	// WeakHashes are those of SHA-1, of less than 224 bits and of a kind that is not known, in any line for hash algorithms but the one for the signatures of
	// packages (hash@rpm), for which the policy FIPS itself has SHA-1: each as "SHA1 (file:line)".
	WeakHashes []string `json:"weak_hashes"`
	// MinRSASize is the smallest RSA key in bits, the lowest of all lines; 0 when no line says so.
	MinRSASize int64 `json:"min_rsa_size"`
	// NotFIPS is what differs from the policy FIPS as the package brings it: another policy in config or state, a file of a program in back-ends that is not the link to the
	// one in /usr/share/crypto-policies/FIPS, one that is missing or that the policy does not have, a file in local.d that would be added to one, a policy FIPS of the host's own,
	// or a file in /usr/share/crypto-policies/FIPS that is not the one of the package (by the checksum in the rpm database). Partial when something could not be compared.
	NotFIPS []string `json:"not_fips"`
	// SSHServer has the lists of algorithms that the policy gives to the server of OpenSSH: ciphers and macs. "" and explicit false without a line.
	SSHServer map[string]facts.Setting `json:"ssh_server"`
	// SSHClient has those that it gives to the client.
	SSHClient map[string]facts.Setting `json:"ssh_client"`
	// Uses says whether the configuration of a program takes the policy: "yes", "no" or "not installed". openssl is "yes" when /etc/pki/tls/openssl.cnf includes the file
	// in the section that OpenSSL uses for the defaults of TLS, and libreswan when /etc/ipsec.conf includes it.
	Uses map[string]facts.Setting `json:"uses"`
}

const (
	cryptoDir      = "/etc/crypto-policies"
	cryptoConfig   = cryptoDir + "/config"
	cryptoCurrent  = cryptoDir + "/state/current"
	cryptoDump     = cryptoDir + "/state/CURRENT.pol"
	cryptoBackEnds = cryptoDir + "/back-ends"
	cryptoShare    = "/usr/share/crypto-policies"
	cryptoFIPS     = cryptoShare + "/" + fipsPolicy
	fipsPolicy     = "FIPS"
	fipsEnabled    = "/proc/sys/crypto/fips_enabled"
	opensslConf    = "/etc/pki/tls/openssl.cnf"
	ipsecConf      = "/etc/ipsec.conf"
)

// cryptoWritten is how long update-crypto-policies takes to write its files: one that was changed later was not written by it. It takes some milliseconds, and longer on a
// slow disk; the times in a copy or an image can be whole seconds.
const cryptoWritten = time.Second

type cryptoPolicyCollector struct{}

func (cryptoPolicyCollector) Name() string          { return "crypto_policy" }
func (cryptoPolicyCollector) Version() int          { return 1 }
func (cryptoPolicyCollector) Access() engine.Access { return engine.AccessFilesystem }
func (cryptoPolicyCollector) Type() reflect.Type    { return reflect.TypeFor[CryptoPolicy]() }

func (cryptoPolicyCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	c := &cryptoReader{fsys: h.FS, facts: &CryptoPolicy{Hashes: []string{}, WeakHashes: []string{}, NotFIPS: []string{}, Settings: map[string]facts.Setting{}, SSHServer: map[string]facts.Setting{}, SSHClient: map[string]facts.Setting{}, Uses: map[string]facts.Setting{}}}
	c.out = engine.Facts{Value: c.facts, Complete: true}
	c.kernel(h)
	c.policies(h)
	c.dump()
	c.compare(ctx)
	c.ssh()
	c.openssl()
	c.libreswan(h)
	return c.out, nil
}

type cryptoReader struct {
	fsys  hostfs.FS
	facts *CryptoPolicy
	out   engine.Facts
}

// unknown notes a field that is not determined, and why.
func (c *cryptoReader) unknown(why error, fields ...string) {
	for _, field := range fields {
		if !slices.Contains(c.out.Unknown, field) {
			c.out.Unknown = append(c.out.Unknown, field)
		}
	}
	c.skip(why.Error())
}

func (c *cryptoReader) skip(why string) {
	if !slices.Contains(c.out.Skipped, why) {
		c.out.Skipped = append(c.out.Skipped, why)
	}
}

// partly notes that NotFIPS may not have everything.
func (c *cryptoReader) partly(why string) {
	c.out.Partial = []string{"not_fips"}
	c.skip(why)
}

func (c *cryptoReader) differs(what string) { c.facts.NotFIPS = append(c.facts.NotFIPS, what) }

func (c *cryptoReader) kernel(h *hostfs.Host) {
	switch {
	case h.Image: // it has no kernel of its own
		return
	case !h.Live:
		c.unknown(errors.New("whether the kernel runs in FIPS mode is known only on the running host"), "settings.fips_enabled")
		return
	}
	data, err := c.fsys.ReadFile(fipsEnabled)
	switch value := trimASCII(string(data)); {
	case hostfs.IsMissing(err):
		c.facts.Settings["fips_enabled"] = facts.Setting{Value: "0", Source: fipsEnabled + " does not exist: the kernel has no FIPS mode"}
	case err != nil:
		c.unknown(err, "settings.fips_enabled")
	case value != "0" && value != "1":
		c.unknown(errors.New(fipsEnabled+" has neither 0 nor 1"), "settings.fips_enabled")
	default:
		c.facts.Settings["fips_enabled"] = facts.Setting{Value: value, Explicit: true, Source: fipsEnabled}
	}
}

var cryptoPolicyRe = regexp.MustCompile(`^[A-Z0-9_.-]+(:[A-Z0-9_.-]+)*$`)

// shownPolicy is the name of a policy, or "another value" for what is no name.
func shownPolicy(name string) string {
	if name != "" && (len(name) > 100 || !cryptoPolicyRe.MatchString(name)) {
		return "another value"
	}
	return name
}

// configuredPolicy reads a file with a policy as update-crypto-policies does: the first line has the policy with its subpolicies, and those after it more
// subpolicies.
func configuredPolicy(data []byte) string {
	policy, subs := "", []string{}
	first := true
	for line := range strings.Lines(string(data)) {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		parts := strings.Split(strings.ToUpper(line), ":")
		if first && parts[0] != "" {
			policy, parts = parts[0], parts[1:]
		}
		first = false
		subs = append(subs, slices.DeleteFunc(parts, func(s string) bool { return s == "" })...)
	}
	return strings.Join(append([]string{policy}, subs...), ":")
}

// policies reads which policy is configured, and which one was applied.
func (c *cryptoReader) policies(h *hostfs.Host) {
	from := cryptoConfig
	data, err := c.fsys.ReadFile(from)
	if hostfs.IsMissing(err) {
		// Without the file, update-crypto-policies takes FIPS in a kernel in FIPS mode, and else the default of the package.
		switch {
		case !h.Live && !h.Image || slices.Contains(c.out.Unknown, "settings.fips_enabled"):
			err = errors.New(cryptoConfig + " does not exist, and the kernel decides which policy counts then")
		case c.facts.Settings["fips_enabled"].Value == "1":
			from, data, err = cryptoConfig+" does not exist, and the kernel is in FIPS mode", []byte(fipsPolicy), nil
		default:
			from = cryptoShare + "/default-config"
			if data, err = c.fsys.ReadFile(from); hostfs.IsMissing(err) {
				from, data, err = cryptoConfig+" does not exist", nil, nil
			}
		}
	}
	if err != nil {
		c.unknown(err, "settings.policy")
		c.partly(err.Error())
	} else {
		c.facts.Settings["policy"] = facts.Setting{Value: shownPolicy(configuredPolicy(data)), Explicit: from == cryptoConfig, Source: from}
	}

	data, err = c.fsys.ReadFile(cryptoCurrent)
	switch {
	case hostfs.IsMissing(err):
		c.facts.Settings["applied"] = facts.Setting{Source: cryptoCurrent + " does not exist"}
	case err != nil:
		c.unknown(err, "settings.applied")
		c.partly(err.Error())
	default:
		c.facts.Settings["applied"] = facts.Setting{Value: shownPolicy(trimASCII(string(data))), Explicit: true, Source: cryptoCurrent}
	}
}

// goodHashes are the hash algorithms with 224 bits or more that a policy can name.
var goodHashes = []string{"SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-256"}

var hashNameRe = regexp.MustCompile(`^[A-Z0-9-]{1,32}$`)

// dump reads what the policy that was applied allows.
func (c *cryptoReader) dump() {
	data, err := c.fsys.ReadFile(cryptoDump)
	switch {
	case hostfs.IsMissing(err):
		return
	case err != nil:
		c.unknown(err, "hashes", "weak_hashes", "min_rsa_size")
		return
	}
	n, hashLines, sizeLines := 0, 0, 0
	for line := range strings.Lines(string(data)) {
		n++
		line, _, _ = strings.Cut(line, "#")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, scope, _ := strings.Cut(trimASCII(key), "@")
		switch key {
		case "hash":
			names := fieldsASCII(value)
			if scope == "" {
				if hashLines++; hashLines == 1 {
					c.facts.Hashes = slices.DeleteFunc(slices.Clone(names), func(h string) bool { return !hashNameRe.MatchString(h) })
				} else {
					c.facts.Hashes = slices.DeleteFunc(c.facts.Hashes, func(h string) bool { return !slices.Contains(names, h) })
				}
			}
			for _, h := range names {
				if slices.Contains(goodHashes, h) || strings.EqualFold(scope, "rpm") && h == "SHA1" {
					continue
				}
				if !hashNameRe.MatchString(h) {
					h = "another value"
				}
				if len(c.facts.WeakHashes) < 100 {
					c.facts.WeakHashes = append(c.facts.WeakHashes, fmt.Sprintf("%s (%s:%d)", h, cryptoDump, n))
				}
			}
		case "min_rsa_size":
			size, err := strconv.ParseInt(trimASCII(value), 10, 64)
			if err != nil {
				size = 0
			}
			if sizeLines++; sizeLines == 1 || size < c.facts.MinRSASize {
				c.facts.MinRSASize = size
			}
		}
	}
}

// compare finds what differs from the policy FIPS of the package.
func (c *cryptoReader) compare(ctx context.Context) {
	for _, key := range []string{"policy", "applied"} {
		if set, ok := c.facts.Settings[key]; ok && set.Value != fipsPolicy {
			value := set.Value
			if value == "" {
				value = "no policy"
			}
			c.differs(value + " (" + set.Source + ")")
		}
	}
	own := cryptoDir + "/policies/" + fipsPolicy + ".pol"
	if _, err := c.fsys.Lstat(own); err == nil {
		c.differs(own + " replaces the policy of the package")
	} else if !hostfs.IsMissing(err) {
		c.partly(err.Error())
	}

	ofPackage, err := c.fsys.ReadDir(cryptoFIPS)
	if err != nil {
		if hostfs.IsMissing(err) {
			c.differs(cryptoFIPS + " does not exist")
		} else {
			c.partly(err.Error())
		}
		return
	}
	var programs []string
	for _, e := range ofPackage {
		if name, ok := strings.CutSuffix(e.Name(), ".txt"); ok {
			programs = append(programs, name)
		}
	}
	if len(programs) == 0 {
		c.differs(cryptoFIPS + " has no files")
	}
	added := c.localFiles(programs)
	links := c.backEnds(programs, added)
	c.state()
	// Which files the packages brought matters only when nothing else is wrong, and reading their database takes the longest.
	if len(c.facts.NotFIPS) == 0 {
		c.checksums(ctx, links, added)
	}
}

const (
	// nssConfig is the one file of back-ends that need not be a link: older versions of the package have no file of NSS in the policy, and the package nss adds to it.
	nssConfig = "nss"
	// nssLocal is the file in local.d that the package nss brings. update-crypto-policies puts it after the policy.
	nssLocal = cryptoDir + "/local.d/nss-p11-kit.config"
)

// backEnds compares /etc/crypto-policies/back-ends with the programs of the policy, and returns the files of the policy that are used. added are the files that belong
// after the policy of NSS.
func (c *cryptoReader) backEnds(programs, added []string) (used []string) {
	entries, err := c.fsys.ReadDir(cryptoBackEnds)
	switch {
	case hostfs.IsMissing(err):
		c.differs(cryptoBackEnds + " does not exist")
		return nil
	case err != nil:
		c.partly(err.Error())
		return nil
	}
	missing := slices.Clone(programs)
	for _, e := range entries {
		name, isConfig := strings.CutSuffix(e.Name(), ".config")
		i := slices.Index(missing, name)
		if i >= 0 && isConfig {
			missing = slices.Delete(missing, i, i+1)
		}
		want := cryptoFIPS + "/" + name + ".txt"
		switch {
		case isConfig && i < 0 && name == nssConfig && e.IsRegular():
			if why := c.changedAfter(e.Path); why != "" {
				c.partly(why)
			}
		case !isConfig || i < 0:
			c.differs(e.Path + " is not a file of the policy")
		case name == nssConfig && e.IsRegular():
			switch same, err := c.sameContent(e.Path, append([]string{want}, added...)); {
			case err != nil:
				c.partly(err.Error())
			case !same:
				c.differs(e.Path + " is not the same as " + strings.Join(append([]string{want}, added...), " and "))
			}
			used = append(used, want)
		case !e.IsSymlink():
			c.differs(e.Path + " is not a link to " + want)
		case name == nssConfig && len(added) > 0:
			c.differs(e.Path + " does not have what " + strings.Join(added, " and ") + " adds")
		default:
			target, err := c.fsys.ReadLink(e.Path)
			if err != nil {
				c.partly(err.Error())
				continue
			}
			if _, err := c.fsys.Stat(e.Path); err != nil && !hostfs.IsMissing(err) { // such as a link of another user on the way, which can lead elsewhere tomorrow
				c.partly(err.Error())
			}
			if at := hostfs.RealPath(c.fsys, e.Path, nil); at == "" || at != hostfs.RealPath(c.fsys, want, nil) {
				if !strings.HasPrefix(target, cryptoShare+"/") {
					target = "another file"
				}
				c.differs(e.Path + " leads to " + target)
			}
			used = append(used, want)
		}
	}
	for _, name := range missing {
		c.differs(cryptoBackEnds + "/" + name + ".config does not exist")
	}
	return used
}

// sameContent says whether a file has what the others have, one after the other.
func (c *cryptoReader) sameContent(name string, others []string) (bool, error) {
	data, err := c.fsys.ReadFile(name)
	if err != nil {
		return false, err
	}
	var want []byte
	for _, other := range others {
		part, err := c.fsys.ReadFile(other)
		if err != nil {
			return false, err
		}
		want = append(want, part...)
	}
	return bytes.Equal(data, want), nil
}

// localFiles finds the files of local.d that update-crypto-policies adds to those of a program. It returns the one that the package nss brings, whose content is still to be
// compared; any other changes the policy.
func (c *cryptoReader) localFiles(programs []string) (ofPackage []string) {
	entries, err := c.fsys.ReadDir(cryptoDir + "/local.d")
	if err != nil {
		if !hostfs.IsMissing(err) {
			c.partly(err.Error())
		}
		return nil
	}
	for _, e := range entries {
		if e.Path == nssLocal {
			ofPackage = append(ofPackage, e.Path)
			continue
		}
		for _, name := range append([]string{nssConfig}, programs...) {
			if ok, _ := path.Match(name+"-*.config", e.Name()); ok {
				c.differs(e.Path + " adds to the file of a program")
				break
			}
		}
	}
	return ofPackage
}

// state looks at the directory where update-crypto-policies says what it did.
func (c *cryptoReader) state() {
	entries, err := c.fsys.ReadDir(cryptoDir + "/state")
	if err != nil {
		if !hostfs.IsMissing(err) { // else it is said above
			c.partly(err.Error())
		}
		return
	}
	dump := false
	for _, e := range entries {
		switch e.Path {
		case cryptoCurrent:
		case cryptoDump:
			dump = true
		default:
			c.differs(e.Path + " is not a file of the policy")
		}
	}
	if !dump {
		c.differs(cryptoDump + " does not exist")
		return
	}
	data, err := c.fsys.ReadFile(cryptoDump)
	if err != nil {
		c.partly(err.Error())
		return
	}
	if first, _, _ := strings.Cut(string(data), "\n"); first != "# Policy "+fipsPolicy+" dump" {
		c.differs(cryptoDump + " is not that of the policy FIPS")
	} else if why := c.changedAfter(cryptoDump); why != "" {
		c.partly(why)
	}
}

// changedAfter says that a file was changed after the policy was applied, "" when it was not. What update-crypto-policies would write into it is not worked out here, so
// whether it is still the same is not known then.
func (c *cryptoReader) changedAfter(name string) string {
	of, err := c.fsys.Stat(name)
	if err != nil {
		return err.Error()
	}
	at, err := c.fsys.Stat(cryptoCurrent)
	if err != nil {
		return err.Error()
	}
	// The time of the last change cannot be set, but it is that of the copy in a root that was restored; an image has none.
	if of.ModTime.Sub(at.ModTime).Abs() > cryptoWritten || of.ChangeTime.Sub(at.ChangeTime).Abs() > cryptoWritten {
		return name + " was not changed together with " + cryptoCurrent + ": run update-crypto-policies --check to see whether it is still what the policy gives"
	}
	return ""
}

// checksums compares files with what the packages crypto-policies and nss brought.
func (c *cryptoReader) checksums(ctx context.Context, policy, nss []string) {
	pkgs := []string{"crypto-policies"}
	if len(nss) > 0 {
		pkgs = append(pkgs, "nss")
	}
	pending := rpmPending(c.fsys)
	digests, err := rpmDigests(ctx, c.fsys, pkgs...)
	if err != nil {
		c.partly(err.Error())
		return
	}
	for _, name := range slices.Sorted(maps.Keys(digests)) {
		if !strings.HasPrefix(name, cryptoFIPS+"/") {
			continue
		}
		switch _, err := c.fsys.Lstat(name); {
		case err == nil:
		case !hostfs.IsMissing(err):
			c.partly(err.Error())
		case pending != "":
			c.partly(name + " does not exist, but " + pending + " has changes that the rpm database does not have yet")
		default:
			c.differs(name + " does not exist")
		}
	}
	for _, name := range slices.Concat(policy, nss) {
		known := digests[name]
		if len(known) == 0 {
			c.partly(name + ": the rpm database has no checksum of it")
			continue
		}
		data, err := c.fsys.ReadFile(name)
		if err != nil {
			c.partly(err.Error())
			continue
		}
		if sum := sha256.Sum256(data); !slices.Contains(known, hex.EncodeToString(sum[:])) {
			if pending != "" {
				c.partly(name + " is not the one that the rpm database has, but " + pending + " has changes that are not in it yet")
				continue
			}
			c.differs(name + " is not the one that its package brought")
		}
	}
}

// ssh reads the lists of algorithms for OpenSSH. Every line counts, though OpenSSH takes the first: the values of several are put together.
func (c *cryptoReader) ssh() {
	for _, of := range []struct {
		field, file string
		lists       map[string]facts.Setting
	}{{"ssh_server", "opensshserver", c.facts.SSHServer}, {"ssh_client", "openssh", c.facts.SSHClient}} {
		file := cryptoBackEnds + "/" + of.file + ".config"
		data, err := c.fsys.ReadFile(file)
		if err != nil && !hostfs.IsMissing(err) {
			c.unknown(err, of.field+".ciphers", of.field+".macs")
			continue
		}
		for _, keyword := range []string{"ciphers", "macs"} {
			set := facts.Setting{Source: file + " has no line for it"}
			if err != nil {
				set.Source = file + " does not exist"
			}
			n := 0
			for line := range strings.Lines(string(data)) {
				n++
				line, _, _ = strings.Cut(line, "#")
				key, value := splitKeyValue(trimASCII(line))
				if !strings.EqualFold(key, keyword) {
					continue
				}
				if len(value) > 2000 || !algorithmListRe.MatchString(value) {
					value = "another value"
				}
				if set.Explicit {
					value = set.Value + "," + value
				} else {
					set.Source = file + ":" + strconv.Itoa(n)
				}
				set.Value, set.Explicit = value, true
			}
			of.lists[keyword] = set
		}
	}
}

var algorithmListRe = regexp.MustCompile(`^[+^-]?[A-Za-z0-9@.,_*?!-]+$`)

// programsMounted is an error when a mounted root has no programs at all: that one is not there says nothing then.
func programsMounted(h *hostfs.Host) error {
	if h.Live || h.Image {
		return nil
	}
	if entries, err := h.FS.ReadDir("/usr/sbin"); err != nil && !hostfs.IsMissing(err) {
		return err
	} else if len(entries) == 0 {
		return errors.New("/usr/sbin has no files: the file system that it is on may not be mounted")
	}
	return nil
}

// libreswan looks for the line of /etc/ipsec.conf that includes the policy.
func (c *cryptoReader) libreswan(h *hostfs.Host) {
	const name = "libreswan"
	if !installed(c.fsys, []string{"/usr/sbin/ipsec", "/usr/libexec/ipsec/pluto", "/usr/local/sbin/ipsec", "/usr/local/libexec/ipsec/pluto"}) {
		if err := programsMounted(h); err != nil {
			c.unknown(err, "uses."+name)
		} else {
			c.facts.Uses[name] = facts.Setting{Value: "not installed", Explicit: true, Source: "no program of Libreswan"}
		}
		return
	}
	data, err := c.fsys.ReadFile(ipsecConf)
	if err != nil && !hostfs.IsMissing(err) {
		c.unknown(err, "uses."+name)
		return
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		line, _, _ = strings.Cut(line, "#")
		word, rest := cutBlank(trimASCII(line))
		if word == "include" && strings.Trim(rest, `"`) == cryptoBackEnds+"/libreswan.config" {
			c.facts.Uses[name] = facts.Setting{Value: "yes", Explicit: true, Source: ipsecConf + ":" + strconv.Itoa(n)}
			return
		}
	}
	source := ipsecConf + " does not include it"
	if err != nil {
		source = ipsecConf + " does not exist"
	}
	c.facts.Uses[name] = facts.Setting{Value: "no", Explicit: true, Source: source}
}
