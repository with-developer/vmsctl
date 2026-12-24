package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/bits"
	"net/netip"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// NFS is the `nfs` facts: /etc/exports and /etc/exports.d/*.exports. They
// describe the static exports; an export added by a command at run time is not
// in them.
type NFS struct {
	// Present is true when /etc/exports or a file in /etc/exports.d exists.
	Present bool `json:"present"`
	// Exports has one entry per client of each exported directory. An entry
	// for the same directory and client as an earlier one of its file is left
	// out: exportfs ignores it.
	Exports []NFSExport `json:"exports"`
}

// NFSExport is one client entry of an exported directory.
type NFSExport struct {
	Path string `json:"path"`
	// Client is the host, network, netgroup or wildcard the entry is for; "*"
	// when the line names none (an export with only options is open to everyone).
	Client string `json:"client"`
	// Everyone is true when the client does not limit the hosts: "*", a name
	// pattern without a letter or digit outside its wildcards (?*, *.*), a network
	// with an IPv4 prefix under 8 or an IPv6 prefix under 7, or gss/krb5 (any host
	// with a Kerberos ticket). Who is in a netgroup is not looked up.
	Everyone bool `json:"everyone"`
	// NoRootSquash is true when the entry lets a remote root act as root, with one
	// of its security flavors (sec=) at least. The options of the line that start
	// with a dash (-no_root_squash) count, and the last of two opposite options does.
	NoRootSquash bool `json:"no_root_squash"`
	// AnonRoot is true when anonuid is 0: the user that a squashed root (or, with
	// all_squash, everyone) is mapped to is root, so the squash takes nothing away.
	// The value counts as exportfs keeps it: 00 and 4294967296 are 0 too.
	AnonRoot bool `json:"anon_root"`
	// Writable is true for rw, with one of the security flavors at least; the
	// default is read-only.
	Writable bool   `json:"writable"`
	Where    string `json:"where"`
}

type nfsCollector struct{}

func (nfsCollector) Name() string          { return "nfs" }
func (nfsCollector) Version() int          { return 4 }
func (nfsCollector) Access() engine.Access { return engine.AccessFilesystem }
func (nfsCollector) Type() reflect.Type    { return reflect.TypeFor[NFS]() }

const (
	nfsExports    = "/etc/exports"
	nfsExportsDir = "/etc/exports.d"
)

func (nfsCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	n := &NFS{Exports: []NFSExport{}}
	var skipped []string
	files := []string{nfsExports}
	entries, err := h.FS.ReadDir(nfsExportsDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		skipped = append(skipped, fmt.Sprintf("%s: %v", nfsExportsDir, err))
	default:
		for _, e := range entries {
			// exportfs leaves out the hidden files.
			if base := path.Base(e.Path); !strings.HasSuffix(base, ".exports") || strings.HasPrefix(base, ".") {
				continue
			}
			if hostfs.RegularFile(h.FS, e) {
				files = append(files, e.Path)
			} else if _, err := h.FS.Stat(e.Path); err != nil && !hostfs.IsMissing(err) { // a link that may lead to a file
				skipped = append(skipped, nfsUnreadable(e.Path, err))
			}
		}
	}
	for _, name := range files {
		data, err := h.FS.ReadFile(name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			// It is there, and what the other files export is still known.
			n.Present = true
			skipped = append(skipped, nfsUnreadable(name, err))
			continue
		}
		n.Present = true
		skipped = append(skipped, parseExports(name, data, n)...)
	}
	f := engine.Facts{Value: n, Complete: len(skipped) == 0, Skipped: skipped}
	if n.Present && !f.Complete {
		// That there are exports is certain, and an open one that was read fails the check.
		f.Complete, f.Partial = true, []string{"exports"}
	}
	return f, nil
}

// nfsUnreadable is the problem of a file that is there but cannot be read.
func nfsUnreadable(name string, err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return name + " cannot be read (run vmsctl as root)"
	}
	return fmt.Sprintf("%s: %v", name, err)
}

// parseExports adds the exports of one file as exportfs reads them (getexportent in
// support/nfs/exports.c of nfs-utils): a directory, then its clients up to the end of the
// line, each a host with "(options)" glued to it. A word that starts with a dash gives
// the options that the clients after it on the line start from; a directory with no client
// at all, or with nothing after such a word, is open to everyone. At something it cannot
// read, exportfs stops and leaves out the rest of the file, and so does this, with a problem.
// Only an option that is not known does not stop this: a newer exportfs may know it.
//
// Of two entries for the same directory and client, exportfs keeps the first ("incompatible
// duplicated export entries ... [IGNORED]"), and never reads the second when it stops at the
// first. So the second one is left out here, when both are in this file and are written the
// same way. Where they are not, both are listed: /srv and /srv/ are the same directory only
// when it exists, exportfs keeps 10.0.0.0/24 and 10.0.0.0/255.255.255.0 apart, and it reads
// a later file also when it stopped in an earlier one.
func parseExports(name string, data []byte, n *NFS) (problems []string) {
	r := &exportsReader{data: data, line: 1}
	seen := map[[2]string]bool{}
	for {
		r.skip(" \t\n\x00")
		where := fmt.Sprintf("%s:%d", name, r.line)
		stop := func(what string) []string {
			return append(problems, where+": "+what+"; the rest of the file is not read")
		}
		dir, res := r.word(nfsPathSize)
		switch res {
		case wordNone:
			if r.exportsLeft() {
				return stop("a line that starts with a carriage return, another control character or empty quotes")
			}
			return problems
		case wordBad:
			return stop("a path that is too long or has a quote that is not closed")
		case wordFound:
		}
		if !strings.HasPrefix(dir, "/") {
			// exportfs takes it from its own working directory.
			problems = append(problems, where+": the path of an export does not start with a slash")
		}
		const badAnonUID = "an anonuid that is not a number"
		unknown := func() {
			if p := where + ": an option that is not known"; !slices.Contains(problems, p) {
				problems = append(problems, p)
			}
		}
		defaults := nfsOptions{nfsFlags: nfsFlags{readOnly: true, rootSquash: true}}
		for first := true; ; first = false {
			client, res := r.client()
			if res == wordNone && !first {
				break
			}
			if res == wordFound && strings.HasPrefix(client, "-") {
				known, valid := defaults.parse(client[1:])
				if !valid {
					return stop(badAnonUID)
				}
				if !known {
					unknown()
				}
				// Only one such word in a row: exportfs takes a second one for a host.
				client, res = r.client()
			}
			if res == wordBad {
				return stop("a client that is too long or has a quote that is not closed")
			}
			host, list, hasOptions := strings.Cut(client, "(")
			opts := defaults
			if hasOptions {
				list, after, closed := strings.Cut(list, ")")
				if !closed || after != "" {
					return stop("a client whose options do not end with a parenthesis")
				}
				opts.flavors = slices.Clone(defaults.flavors)
				known, valid := opts.parse(list)
				if !valid {
					return stop(badAnonUID)
				}
				if !known {
					unknown()
				}
			}
			if host == "" && hasOptions {
				host = "*"
			}
			entry := [2]string{dir, host} // exportfs does not take a client that is left out for *
			if seen[entry] {
				continue
			}
			seen[entry] = true
			if host == "" {
				host = "*"
			}
			n.Exports = append(n.Exports, NFSExport{
				Path: dir, Client: host, Everyone: nfsEveryone(host), NoRootSquash: opts.any(nfsFlags.rootIsRoot), AnonRoot: opts.anonRoot,
				Writable: opts.any(func(f nfsFlags) bool { return !f.readOnly }), Where: where,
			})
		}
	}
}

// The sizes of the buffers exportfs reads a path and a client into; a longer word is an error.
const (
	nfsPathSize   = 1025
	nfsClientSize = 512
)

// exportsReader reads the words of an exports file (support/nfs/xio.c of nfs-utils).
type exportsReader struct {
	data []byte
	pos  int
	line int
}

type wordResult int

const (
	// wordNone is the end of the line or of the file, but also empty quotes and a control
	// character that ends a word before it starts, which exportfs does not tell apart.
	wordNone wordResult = iota
	wordFound
	// wordBad is a word that is too long, or a quote that is not closed: exportfs takes the
	// rest of the file into the word then.
	wordBad
)

// peek returns the next character and the number of bytes it takes, 0 at the end of the
// file. A backslash at the end of a line, with the blanks that start the next line, is a space.
func (r *exportsReader) peek() (c byte, size int) {
	rest := r.data[r.pos:]
	if len(rest) == 0 {
		return 0, 0
	}
	if !bytes.HasPrefix(rest, []byte("\\\n")) {
		return rest[0], 1
	}
	return ' ', len(rest) - len(bytes.TrimLeft(rest[2:], " \t"))
}

func (r *exportsReader) advance(size int) {
	r.line += bytes.Count(r.data[r.pos:r.pos+size], []byte("\n"))
	r.pos += size
}

// skip skips the characters of set, and a comment where a word could start. A comment
// ends with its line: a backslash does not continue it.
func (r *exportsReader) skip(set string) {
	for {
		c, size := r.peek()
		switch {
		case size == 0:
			return
		case c == '#':
			end := bytes.IndexByte(r.data[r.pos:], '\n')
			if end < 0 {
				end = len(r.data) - r.pos
			}
			r.advance(end)
		case strings.IndexByte(set, c) >= 0:
			r.advance(size)
		default:
			return
		}
	}
}

// client reads the next client of the line.
func (r *exportsReader) client() (string, wordResult) {
	r.skip(" \t\x00")
	return r.word(nfsClientSize)
}

// word reads up to the next white space that is not in quotes. Quotes may start and end
// anywhere in it, and \040 is the character of that octal code, in a client as in a path.
func (r *exportsReader) word(limit int) (string, wordResult) {
	var w []byte
	quoted := false
	for len(w) < limit {
		c, size := r.peek()
		if size == 0 || !quoted && strings.IndexByte(" \t\n\v\f\r", c) >= 0 {
			if c != '\n' { // the end of the line is the next word's to see
				r.advance(size)
			}
			break
		}
		r.advance(size)
		if c == '"' {
			quoted = !quoted
			continue
		}
		w = append(w, c)
		if i := len(w) - 4; i >= 0 && w[i] == '\\' {
			if code, err := strconv.ParseUint(string(w[i+1:]), 8, 8); err == nil {
				w = append(w[:i], byte(code))
			}
		}
	}
	switch {
	case quoted || len(w) >= limit:
		return "", wordBad
	case len(w) == 0:
		return "", wordNone
	}
	text, _, _ := strings.Cut(string(w), "\x00") // a C string
	return text, wordFound
}

// exportsLeft reports whether the rest of the file has a line that is not blank or a comment.
func (r *exportsReader) exportsLeft() bool {
	for line := range bytes.Lines(r.data[r.pos:]) {
		if line = bytes.TrimSpace(line); len(line) > 0 && line[0] != '#' {
			return true
		}
	}
	return false
}

// nfsFlags are the options of an export that the facts are about.
type nfsFlags struct{ readOnly, rootSquash, allSquash bool }

// rootIsRoot reports whether a remote root stays root; all_squash maps root too.
func (f nfsFlags) rootIsRoot() bool { return !f.rootSquash && !f.allSquash }

// nfsOptions are the options of a client, or the ones the clients of a line start from.
type nfsOptions struct {
	nfsFlags
	anonRoot bool // anonuid is 0, for every flavor
	// flavors has the flags of each security flavor that sec= names, which are the ones
	// that count when there are any: the options after a sec= are for its flavors only.
	flavors []nfsFlavor
}

type nfsFlavor struct {
	name string
	nfsFlags
}

// any reports whether f is true for the export, with one of its flavors at least.
func (o *nfsOptions) any(f func(nfsFlags) bool) bool {
	if len(o.flavors) == 0 {
		return f(o.nfsFlags)
	}
	return slices.ContainsFunc(o.flavors, func(v nfsFlavor) bool { return f(v.nfsFlags) })
}

// parse applies a list of options in its order, so that the last one of a pair such as
// root_squash and no_root_squash wins (parseopts in support/nfs/exports.c). known is
// false when it left out an option it does not know, and valid when an anonuid is not a number,
// where exportfs stops; the values of the others are not checked.
func (o *nfsOptions) parse(list string) (known, valid bool) {
	known = true
	var active []string // the flavors of the last sec= of this list
	set := func(f func(*nfsFlags)) {
		f(&o.nfsFlags)
		for i := range o.flavors {
			if slices.Contains(active, o.flavors[i].name) {
				f(&o.flavors[i].nfsFlags)
			}
		}
	}
	for rest := strings.TrimLeft(list, " \t"); rest != ""; {
		var opt string
		opt, rest, _ = strings.Cut(rest, ",")
		rest = strings.TrimLeft(rest, " \t")
		switch opt {
		case "ro", "rw":
			set(func(f *nfsFlags) { f.readOnly = opt == "ro" })
			continue
		case "root_squash", "no_root_squash":
			set(func(f *nfsFlags) { f.rootSquash = opt == "root_squash" })
			continue
		case "all_squash", "no_all_squash":
			set(func(f *nfsFlags) { f.allSquash = opt == "all_squash" })
			continue
		}
		key, value, hasValue := strings.Cut(opt, "=")
		if hasValue && key == "sec" {
			active = nil
			for flavor := range strings.SplitSeq(value, ":") {
				switch flavor {
				case "unix":
					flavor = "sys"
				case "null":
					flavor = "none"
				case "sys", "none", "krb5", "krb5i", "krb5p":
				default:
					known = false
					continue
				}
				active = append(active, flavor)
				if !slices.ContainsFunc(o.flavors, func(v nfsFlavor) bool { return v.name == flavor }) {
					o.flavors = append(o.flavors, nfsFlavor{flavor, o.nfsFlags})
				}
			}
			continue
		}
		if hasValue && key == "anonuid" {
			root, ok := nfsRootID(value)
			if !ok {
				return known, false
			}
			o.anonRoot = root
			continue
		}
		if takesValue, ok := nfsOtherOptions[key]; !ok || takesValue != hasValue && key != "mountpoint" && key != "mp" {
			known = false
		}
	}
	return known, true
}

// nfsRootID reports whether a user ID is 0 to exportfs, which reads it with strtol and keeps the
// low 32 bits: 4294967296 is 0, and so is everything below the smallest number. ok is false when it
// is not a number.
func nfsRootID(value string) (root, ok bool) {
	value = strings.TrimLeft(value, " \t\n\v\f\r")
	n, err := strconv.ParseInt(value, 10, 64)
	if errors.Is(err, strconv.ErrRange) && strings.Trim(value[1:], "0123456789") == "" {
		err = nil // n is the nearest number, as with strtol
	}
	return err == nil && n&math.MaxUint32 == 0, err == nil
}

// nfsOtherOptions are the options of exportfs that the facts are not about (nfs-utils 1.3.0
// to 2.8.3, and the ones added since); true for the ones with a value.
var nfsOtherOptions = map[string]bool{
	"secure": false, "insecure": false, "sync": false, "async": false, "nordirplus": false, "security_label": false,
	"nohide": false, "hide": false, "crossmnt": false, "nocrossmnt": false, "wdelay": false, "no_wdelay": false,
	"subtree_check": false, "no_subtree_check": false, "auth_nlm": false, "no_auth_nlm": false,
	"secure_locks": false, "insecure_locks": false, "acl": false, "no_acl": false, "pnfs": false, "no_pnfs": false,
	"anonuid": true, "anongid": true, "squash_uids": true, "squash_gids": true, "fsid": true,
	"mountpoint": false, "mp": false, "refer": true, "replicas": true, "xprtsec": true, "reexport": true,
	"sign_fh": false, "read_io": true, "write_io": true,
}

// nfsEveryone reports whether a client does not limit the hosts:
//   - "*", the client of an entry that names none;
//   - gss/krb5, gss/krb5i and gss/krb5p, the old way to write *(sec=krb5): whoever has a
//     Kerberos ticket, on any host;
//   - a network wider than any that one organization has: an IPv4 prefix under 8 (10.0.0.0/8
//     is the widest private network), an IPv6 prefix under 7 (fc00::/7), so that 0.0.0.0/0
//     cut in two counts too;
//   - a name pattern without a letter or digit outside its wildcards (?*, *.*, [a-z]*),
//     which names no host and no domain. *.example.com does, and so does *.com.
//
// Who is in a netgroup (@name) is not looked up.
func nfsEveryone(client string) bool {
	if client == "*" || strings.HasPrefix(client, "gss/") {
		return true
	}
	if strings.HasPrefix(client, "@") {
		return false
	}
	if addr, mask, ok := strings.Cut(client, "/"); ok {
		// exportfs takes [::]/0 for a pattern that matches nothing, but it is meant to be this.
		if ip, err := netip.ParseAddr(strings.Trim(addr, "[]")); err == nil {
			bits, ok := nfsMaskBits(mask, ip.Is4())
			return ok && (bits < 7 || bits < 8 && ip.Is4())
		}
	}
	if _, err := netip.ParseAddr(strings.Trim(client, "[]")); err == nil {
		return false // one host; exportfs takes [2001:db8::1] for a pattern of one character
	}
	wildcard := false
	for i := 0; i < len(client); i++ {
		switch c := client[i]; {
		case c == '*' || c == '?':
			wildcard = true
		case c == '[':
			wildcard = true
			i++
			if strings.HasPrefix(client[i:], "^") {
				i++
			}
			if strings.HasPrefix(client[i:], "]") { // the first character of the class
				i++
			}
			end := strings.IndexByte(client[i:], ']')
			if end < 0 {
				return true
			}
			i += end
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= 0x80:
			return false
		}
	}
	return wildcard
}

// nfsMaskBits returns the length of the prefix that a mask such as 24 or 255.255.255.0
// gives a network, and false for a mask that exportfs refuses. For a mask with holes it is
// the length up to the first: 10.0.0.0/0.0.0.255 is not a part of 10.0.0.0/8.
func nfsMaskBits(mask string, v4 bool) (int, bool) {
	if v4 && strings.Contains(mask, ".") || !v4 && strings.Contains(mask, ":") {
		m, err := netip.ParseAddr(mask)
		if err != nil || m.Is4() != v4 {
			return 0, false
		}
		n := 0
		for _, b := range m.AsSlice() {
			ones := bits.LeadingZeros8(^b)
			n += ones
			if ones < 8 {
				break
			}
		}
		return n, true
	}
	if mask == "" { // as strtoul reads it
		return 0, true
	}
	n, err := strconv.Atoi(mask)
	return n, err == nil && n >= 0
}
