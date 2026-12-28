package collect

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Resolver are the `resolver` facts: where programs of the host ask for names.
type Resolver struct {
	// UsesDNS is false when the line hosts of /etc/nsswitch.conf has only services that look into files of the host or know its own name.
	UsesDNS bool `json:"uses_dns"`
	// Usable is how many different name servers of /etc/resolv.conf the C library asks, of the first three. The loopback addresses (127.0.0.53, ::1) and 0.0.0.0 count as one server together. Another address of the host itself is
	// not told from that of another server.
	Usable int64 `json:"usable"`
}

const resolvConf = "/etc/resolv.conf"

type resolverCollector struct{}

func (resolverCollector) Name() string          { return "resolver" }
func (resolverCollector) Version() int          { return 1 }
func (resolverCollector) Access() engine.Access { return engine.AccessFilesystem }
func (resolverCollector) Type() reflect.Type    { return reflect.TypeFor[Resolver]() }

func (resolverCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	r := &Resolver{UsesDNS: true}
	f := engine.Facts{Value: r, Complete: true}
	unknown := func(field, why string) {
		f.Unknown, f.Skipped = append(f.Unknown, field), append(f.Skipped, why)
	}
	switch data, err := h.FS.ReadFile("/etc/nsswitch.conf"); {
	case hostfs.IsMissing(err):
	case err != nil:
		unknown("uses_dns", err.Error())
	default:
		r.UsesDNS = hostsUseDNS(string(data))
	}
	switch data, err := h.FS.ReadFile(resolvConf); {
	case err == nil:
		r.Usable = nameServers(string(data))
	case !hostfs.IsMissing(err):
		unknown("usable", err.Error())
	case !h.Live: // made at boot, in /run or in place
		unknown("usable", resolvConf+" does not exist or leads to a file that does not: a running system may make it")
	}
	return f, nil
}

// hostsUseDNS reports whether a service in a line for hosts may ask a name server, or there is no such line.
func hostsUseDNS(conf string) bool {
	uses, found := false, false
	for line := range strings.Lines(conf) {
		line, _, _ = strings.Cut(line, "#")
		database, services, ok := strings.Cut(line, ":")
		if !ok || trimASCII(database) != "hosts" {
			continue
		}
		for { // [NOTFOUND=return] and the like, what to do after a service
			before, rest, open := strings.Cut(services, "[")
			_, after, closed := strings.Cut(rest, "]")
			if !open || !closed {
				break
			}
			services = before + " " + after
		}
		words := strings.FieldsFunc(services, isASCIISpaceRune)
		found = found || len(words) > 0
		for _, w := range words {
			uses = uses || !slices.Contains([]string{"files", "myhostname", "mymachines"}, w)
		}
	}
	return uses || !found
}

// nameServers counts what the C library (glibc) asks: a line begins with the word, a comment is no line, and one with something else than an address is passed over.
func nameServers(conf string) int64 {
	seen := map[netip.Addr]map[string]bool{} // the links that they are on (fe80::1%eth0), by address
	n := 0
	for line := range strings.Lines(conf) {
		rest, ok := strings.CutPrefix(line, "nameserver")
		if !ok || rest == "" || rest[0] != ' ' && rest[0] != '\t' {
			continue
		}
		rest = strings.TrimLeft(rest, " \t")
		if i := strings.IndexAny(rest, " \t\n"); i >= 0 {
			rest = rest[:i]
		}
		addr, ok := numericAddr(rest)
		if !ok {
			continue
		}
		if n++; n > 3 {
			break
		}
		if addr = addr.Unmap(); addr.IsLoopback() || addr.IsUnspecified() {
			addr = netip.IPv6Loopback()
		}
		zone := addr.Zone()
		if addr = addr.WithZone(""); seen[addr] == nil {
			seen[addr] = map[string]bool{}
		}
		if zone != "" {
			seen[addr][zone] = true
		}
	}
	servers := 0
	for _, zones := range seen { // without a link it can be the same as one with it
		servers += max(1, len(zones))
	}
	return int64(servers)
}

// numericAddr reads an address as inet_aton and inet_pton do: 127.1 and 0x7f.0.0.1 are 127.0.0.1.
func numericAddr(s string) (netip.Addr, bool) {
	if strings.Contains(s, ":") {
		addr, err := netip.ParseAddr(s)
		return addr, err == nil
	}
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var ip uint64
	for i, p := range parts {
		if p == "" || strings.ContainsAny(p, "_+-bBoO") && !strings.HasPrefix(strings.ToLower(p), "0x") || strings.Contains(p, "_") {
			return netip.Addr{}, false
		}
		n, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		if i < len(parts)-1 {
			if n > 255 {
				return netip.Addr{}, false
			}
			ip |= n << (24 - 8*i)
			continue
		}
		if n >= 1<<(8*(5-len(parts))) {
			return netip.Addr{}, false
		}
		ip |= n
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
}

// --- /etc/aliases -----------------------------------------------------------

// MailAliases are the `mail_aliases` facts: who gets the mail of accounts that are none.
type MailAliases struct {
	// Settings has postmaster: "root", or that it is something else, which is not shown, as it can be a command. It has an empty value and explicit false when /etc/aliases has no line for it.
	Settings map[string]facts.Setting `json:"settings"`
}

const aliasesFile = "/etc/aliases"

type mailAliasesCollector struct{}

func (mailAliasesCollector) Name() string          { return "mail_aliases" }
func (mailAliasesCollector) Version() int          { return 1 }
func (mailAliasesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (mailAliasesCollector) Type() reflect.Type    { return reflect.TypeFor[MailAliases]() }

func (mailAliasesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	m := &MailAliases{Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: m, Complete: true}
	data, err := h.FS.ReadFile(aliasesFile)
	if err != nil && !hostfs.IsMissing(err) {
		return engine.Facts{}, err
	}
	postmaster, problem := postmasterAlias(string(data))
	if problem == "" {
		problem = aliasesOfPostfix(ctx, h)
	}
	if problem != "" {
		f.Unknown, f.Skipped = []string{"settings.postmaster"}, []string{problem}
		return f, nil
	}
	m.Settings["postmaster"] = postmaster
	return f, nil
}

// postmasterAlias reads the file as postalias does: a line that begins with a blank goes on with the one before, also over comments and empty lines, names have no case, and the first
// line for a name counts.
func postmasterAlias(data string) (s facts.Setting, problem string) {
	s = facts.Setting{Source: "no line of " + aliasesFile + " is for postmaster"}
	type entry struct {
		text string
		line int
	}
	var entries []entry
	n := 0
	for line := range strings.Lines(data) {
		n++
		switch trimmed := trimASCII(line); {
		case trimmed == "" || trimmed[0] == '#':
		case !strings.ContainsRune(asciiSpace, rune(line[0])):
			entries = append(entries, entry{trimmed, n})
		case len(entries) > 0:
			entries[len(entries)-1].text += " " + trimmed
		}
	}
	for _, e := range entries {
		name, value, ok := strings.Cut(e.text, ":")
		where := fmt.Sprintf("%s:%d", aliasesFile, e.line)
		switch name = strings.ToLower(trimASCII(name)); {
		case !ok:
		case name == "postmaster":
			if value = strings.TrimPrefix(trimASCII(value), `\`); value != "root" { // with a backslash before it, a .forward file does not count
				value = "another address than root"
			}
			return facts.Setting{Value: value, Explicit: true, Source: where}, ""
		case strings.Contains(name, `\`), strings.ContainsAny(name, `"(`) && strings.Contains(mailNoise.ReplaceAllString(name, ""), "postmaster"):
			return s, where + ": a name that is written in a way that is not followed"
		}
	}
	return s, ""
}

// mailNoise is what stands in a name and is no part of it: quotes and comments.
var mailNoise = regexp.MustCompile(`"|\([^()]*\)|\s`)

// aliasesOfPostfix says why Postfix may not use what is in /etc/aliases, "" when it does or is not there.
func aliasesOfPostfix(ctx context.Context, h *hostfs.Host) string {
	data, err := h.FS.ReadFile(postfixMainCF)
	if hostfs.IsMissing(err) {
		return ""
	}
	if err != nil {
		return err.Error()
	}
	if problem := postfixElsewhere(ctx, h); problem != "" {
		return problem
	}
	conf := parsePostfix(postfixDir, data, map[string]facts.Setting{})
	master, err := h.FS.ReadFile(postfixMasterCF)
	if err != nil && !hostfs.IsMissing(err) {
		return err.Error()
	}
	for _, s := range conf.services(h.FS, master) {
		if _, ok := s.overrides(conf.with("alias_maps")); ok {
			return fmt.Sprintf("the %s service of Postfix has its own alias_maps (%s:%d)", s.name, postfixMasterCF, s.line)
		}
	}
	value, source, set := conf.get("alias_maps")
	if !set { // the default has the file, as hash or as lmdb
		kind := "hash"
		if !isFile(h.FS, aliasesFile+".db") && postfixHasKind(h.FS, "lmdb") {
			kind = "lmdb"
		}
		return cmp.Or(aliasesTableIsOld(h, ".db"), aliasesTableIsOld(h, ".lmdb"), aliasesTable(h, conf, kind))
	}
	tables := postfixFields(value)
	if len(tables) == 0 {
		return "Postfix looks into no table of aliases: alias_maps is empty (" + source + ")"
	}
	kind, file, _ := strings.Cut(postfixTable(tables[0]), ":")
	if !hasKey(aliasesEndings, kind) || file != aliasesFile { // texthash: cannot read the form of this file
		return "Postfix looks into another table of aliases before " + aliasesFile + ", or not into this file (" + source + ")"
	}
	if (kind == "lmdb" || kind == "cdb") && !postfixHasKind(h.FS, kind) {
		return "whether Postfix has the program part for the kind of table that alias_maps names, " + kind + ", cannot be told (" + source + ")"
	}
	return aliasesTable(h, conf, kind)
}

// postfixHasKind reports whether the package for a kind of table is installed, of those that Postfix does not always have.
func postfixHasKind(fsys hostfs.FS, kind string) bool {
	return isFile(fsys, "/usr/lib64/postfix/postfix-"+kind+".so") || isFile(fsys, "/usr/lib/postfix/postfix-"+kind+".so")
}

// aliasesEndings are the names of the tables that newaliases makes of the file, by kind.
var aliasesEndings = map[string]string{"hash": ".db", "btree": ".db", "lmdb": ".lmdb", "cdb": ".cdb"}

// aliasesTable says why the table that Postfix reads may not have what is in the file. When it is not there, the start of Postfix makes it, as long as alias_database has the file.
func aliasesTable(h *hostfs.Host, conf postfixMain, kind string) string {
	table := aliasesFile + aliasesEndings[kind]
	switch _, err := h.FS.Stat(table); {
	case err == nil:
		return aliasesTableIsOld(h, aliasesEndings[kind])
	case !hostfs.IsMissing(err):
		return err.Error()
	}
	databases, source, set := conf.get("alias_database")
	if set && !slices.ContainsFunc(postfixFields(databases), func(db string) bool { return postfixTable(db) == kind+":"+aliasesFile }) {
		return table + ", which Postfix reads, is not there, and newaliases does not make it: alias_database has another file (" + source + ")"
	}
	return ""
}

// aliasesTableIsOld says so when newaliases has not run after a change of the file. The start of Postfix makes a table again when it is older than the file. A file that was copied over with its old date
// is one that Postfix takes for unchanged, so the time that no program can set counts too.
func aliasesTableIsOld(h *hostfs.Host, ending string) string {
	if !h.Live {
		return ""
	}
	table, err := h.FS.Stat(aliasesFile + ending)
	text, textErr := h.FS.Stat(aliasesFile)
	if err != nil || textErr != nil {
		return ""
	}
	if link, err := h.FS.Lstat(aliasesFile); err == nil && link.ChangeTime.After(text.ChangeTime) {
		text.ChangeTime = link.ChangeTime
	}
	if table.ModTime.Before(text.ModTime) || table.ChangeTime.Before(text.ChangeTime) {
		return aliasesFile + ending + " is older than " + aliasesFile + " or its last change, so Postfix may use what was there before: run newaliases"
	}
	return ""
}

func hasKey[V any](m map[string]V, key string) bool { _, ok := m[key]; return ok }

// --- key files of GLib ------------------------------------------------------

// keyLine is a line of a section.
type keyLine struct{ key, value, source string }

// keyFileLines returns the lines of a section, also of one that is there several times, as GLib reads them. conditional is true when there is a section [.config]; ok is false for a file that GLib
// refuses.
func keyFileLines(file, data, section string) (lines []keyLine, conditional, ok bool) {
	at, n := "", 0
	for line := range strings.Lines(data) {
		n++
		line = trimASCII(line)
		switch {
		case line == "" || line[0] == '#':
			continue
		case line[0] == '[':
			if at = strings.TrimSuffix(line[1:], "]"); at == "" || at == line[1:] || strings.ContainsAny(at, "[]") {
				return nil, false, false
			}
			conditional = conditional || at == ".config"
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if key = trimASCII(key); !found || key == "" || at == "" {
			return nil, false, false
		}
		if at == section {
			lines = append(lines, keyLine{key, trimASCII(value), fmt.Sprintf("%s:%d", file, n)})
		}
	}
	return lines, conditional, true
}
