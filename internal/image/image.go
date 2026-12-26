// Package image reads a container image archive (what `docker save` or `skopeo copy oci-archive:`
// writes), or an OCI layout directory (what `skopeo copy oci:` or `crane pull --format oci` writes), into a
// merged filesystem that the scan reads like a mounted root (ADR 0011). Its tree is in memory; contents that a scan
// seldom reads stay in the archive until they are asked for (ADR 0027).
//
// The archive is untrusted input. Anything ambiguous, over a limit or different from what a container
// runtime would see refuses the whole scan: a partial filesystem would make checks for absent files pass.
// Nothing is written to disk and nothing is run.
package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/internal/panics"
)

// Limits on what an archive may do. A hostile archive is bounded by these, whatever it claims.
const (
	maxOuterEntries = 100_000
	maxJSON         = 8 << 20
	maxEntries      = 3_000_000        // entries over all layers
	maxBytes        = int64(16) << 30  // decompressed bytes over all layers
	maxAgain        = int64(64) << 30  // decompressed bytes to find contents again in compressed layers, over the scan
	maxContents     = int64(512) << 20 // the largest file whose contents can be read (what collectors read of a package database)
	maxOuterLinks   = 8
)

// Image is a loaded image.
type Image struct {
	// FS is the merged filesystem of the layers. It reads from the archive, which has to stay where it is until the scan
	// is over; closing it closes the archive.
	FS *hostfs.ImageFS
	// Label names the image in the report: its reference when the archive has one, else the file name.
	Label string
	// Layers is how many layers were applied.
	Layers int
	// Ref is the reference (repository and tag) the archive names the image with, "" when it names none (then Label is
	// the file name). Digest is the image ID: the sha256 of its configuration, as `docker images --no-trunc` shows it.
	Ref    string
	Digest string
	// Command is what a container of the image runs: its ENTRYPOINT and CMD. It can hold secrets (hostfs.Host).
	Command []string
}

// Load reads the archive at file, or the OCI layout in the directory file. It honors ctx while it reads.
func Load(ctx context.Context, file string) (img *Image, err error) {
	defer func() {
		if recover() != nil { // what the panic says can hold a value of the image: the error says only where it was (ADR 0026)
			img, err = nil, fmt.Errorf("reading the image archive panicked: %s", panics.Bug(panics.Site()))
		}
	}()
	if fi, err := os.Stat(file); err == nil && fi.IsDir() { //nolint:forbidigo // the path the user named, not the scanned host
		return loadDir(ctx, file)
	}
	f, err := os.Open(file) //nolint:forbidigo,gosec // the archive the user named, not the scanned host (G304)
	if err != nil {
		return nil, err
	}
	defer func() {
		if img == nil {
			_ = f.Close()
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file: an image archive is read from a file, not a pipe or a device", file)
	}
	var magic [8]byte
	if _, err := io.ReadFull(f, magic[:]); err == nil {
		if kind := compression(magic[:]); kind != "" {
			return nil, fmt.Errorf("%s is %s-compressed: unpack it first (the archive of docker save is a plain tar)", file, kind)
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	idx, err := indexOuter(f)
	if err != nil {
		return nil, err
	}
	return build(ctx, archive{f: f, idx: idx}, strings.TrimSuffix(path.Base(file), path.Ext(file)))
}

// loadDir reads an OCI layout (or the files of a docker save) from a directory. Every file is opened through an os.Root of
// the directory, so no name and no symbolic link reaches outside it; and only regular files are read.
func loadDir(ctx context.Context, dir string) (img *Image, err error) {
	root, err := os.OpenRoot(dir) //nolint:forbidigo // the directory the user named, not the scanned host
	if err != nil {
		return nil, err
	}
	defer func() {
		if img == nil {
			_ = root.Close()
		}
	}()
	label := filepath.Base(dir)
	if abs, err := filepath.Abs(dir); err == nil { // "." names the directory it is
		label = filepath.Base(abs)
	}
	return build(ctx, layout{root: root}, label)
}

// build reads the plan of the image from src and applies its layers.
func build(ctx context.Context, src source, fallbackLabel string) (*Image, error) {
	p, err := readPlan(src, fallbackLabel)
	if err != nil {
		return nil, err
	}
	b := hostfs.NewImageBuilder()
	st := &state{ctx: ctx, buf: make([]byte, 64<<10)}
	ls := &layers{src: src}
	for i, l := range p.layers {
		b.BeginLayer()
		r, err := src.open(l.name)
		if err != nil {
			return nil, fmt.Errorf("layer %d (%q): %w", i+1, l.name, err)
		}
		var diff string
		if i < len(p.diffIDs) {
			diff = p.diffIDs[i]
		}
		packed, err := applyLayer(r, b, st, i, l.digest, diff)
		_ = r.Close()
		if err != nil {
			return nil, fmt.Errorf("layer %d (%q): %w", i+1, l.name, err)
		}
		ls.list = append(ls.list, layer{name: l.name, packed: packed})
	}
	img := &Image{FS: b.Finish(ls), Label: p.label, Layers: len(p.layers), Digest: p.configDigest, Command: p.command}
	if p.fromRef {
		img.Ref = p.label
	}
	return img, nil
}

// source is where the files of an image are: the entries of an archive, or the files of a directory.
type source interface {
	// has says whether an entry of that name is there, whatever it is: reading it then says what is wrong with it, so that a
	// manifest.json that cannot be read refuses the scan instead of letting index.json be read in its place.
	has(name string) (bool, error)
	read(name string) ([]byte, error) // a small file: a manifest, a configuration (up to maxJSON)
	open(name string) (blob, error)   // a layer
	Close() error
}

// blob is an open layer, as it is stored.
type blob interface {
	io.Reader
	io.ReaderAt
	io.Closer
}

// layers reads the contents of files again from the layers of a loaded image (ADR 0027). The layers were checked against
// their digests when they were loaded; the caller checks that what it gets is still the same.
type layers struct {
	src   source
	list  []layer
	again int64 // bytes unpacked again so far
}

type layer struct {
	name   string
	packed bool // compressed with gzip: a place is reached by unpacking what is before it
}

// ReadStored implements hostfs.ImageReader. It goes over each layer once.
func (ls *layers) ReadStored(ctx context.Context, places []hostfs.ImageStored) ([][]byte, error) {
	out := make([][]byte, 0, len(places))
	for len(places) > 0 {
		n := places[0].Layer
		end := slices.IndexFunc(places, func(p hostfs.ImageStored) bool { return p.Layer != n })
		if end < 0 {
			end = len(places)
		}
		data, err := ls.readLayer(ctx, ls.list[n], places[:end])
		if err != nil {
			return nil, fmt.Errorf("%q: %w", ls.list[n].name, err)
		}
		out, places = append(out, data...), places[end:]
	}
	return out, nil
}

func (ls *layers) readLayer(ctx context.Context, l layer, places []hostfs.ImageStored) ([][]byte, error) {
	b, err := ls.src.open(l.name)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	var unpacked io.Reader
	if l.packed {
		zr, err := gzip.NewReader(bufio.NewReaderSize(b, 64<<10))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		unpacked = &againReader{ctx: ctx, r: zr, ls: ls}
	}
	out := make([][]byte, 0, len(places))
	pos := int64(0)
	for _, p := range places {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r := unpacked
		if r == nil {
			r = io.NewSectionReader(b, p.Offset, p.Size)
		} else if _, err := io.CopyN(io.Discard, r, p.Offset-pos); err != nil {
			return nil, err
		}
		data := make([]byte, p.Size)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, err
		}
		out, pos = append(out, data), p.Offset+p.Size
	}
	return out, nil
}

// Close implements hostfs.ImageReader.
func (ls *layers) Close() error { return ls.src.Close() }

// againReader unpacks a layer again, within the bound of the scan.
type againReader struct {
	ctx context.Context
	r   io.Reader
	ls  *layers
}

func (a *againReader) Read(p []byte) (int, error) {
	if err := a.ctx.Err(); err != nil {
		return 0, err
	}
	if a.ls.again >= maxAgain {
		return 0, fmt.Errorf("more than %d GiB unpacked to read files again: %w", maxAgain>>30, hostfs.ErrImageLimit)
	}
	n, err := a.r.Read(p)
	a.ls.again += int64(n)
	return n, err
}

// archive is a source in a tar file: its index of entries.
type archive struct {
	f   *os.File
	idx map[string]outerEntry
}

func (a archive) has(name string) (bool, error) {
	_, ok := a.idx[name]
	return ok, nil
}

func (a archive) read(name string) ([]byte, error) { return readOuter(a.f, a.idx, name) }

func (a archive) Close() error { return a.f.Close() }

// section is a layer in the archive, which stays open when the layer is closed.
type section struct{ *io.SectionReader }

func (section) Close() error { return nil }

func (a archive) open(name string) (blob, error) {
	_, e, err := resolveOuter(a.idx, name)
	if err != nil {
		return nil, err
	}
	return section{io.NewSectionReader(a.f, e.off, e.size)}, nil
}

// layout is a source in a directory, opened as an os.Root: a name or a link that leads out of it is refused.
type layout struct {
	root *os.Root
}

// regular opens name if it is a regular file. The type is checked before the file is opened (opening a FIFO would wait for a
// writer, forever) and again on what was opened, which must be the same file.
func (l layout) regular(name string) (*os.File, int64, error) {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\x00") {
		return nil, 0, fmt.Errorf("%q is not a file of the directory", name)
	}
	before, err := l.root.Stat(name)
	if err != nil {
		return nil, 0, fmt.Errorf("%q: %w", name, err)
	}
	if !before.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%q is not a regular file", name)
	}
	f, err := l.root.Open(name)
	if err != nil {
		return nil, 0, fmt.Errorf("%q: %w", name, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(before, fi) {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%q changed while it was opened", name)
	}
	return f, fi.Size(), nil
}

// has is true for any entry of that name, a link (in or out) or anything else: only "no such file" is absent.
func (l layout) has(name string) (bool, error) {
	_, err := l.root.Lstat(name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("%q: %w", name, err)
}

func (l layout) read(name string) ([]byte, error) {
	f, size, err := l.regular(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if size > maxJSON {
		return nil, fmt.Errorf("%q is %d bytes: %w", name, size, hostfs.ErrImageLimit)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxJSON+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxJSON { // it grew while read
		return nil, fmt.Errorf("%q is over %d bytes: %w", name, maxJSON, hostfs.ErrImageLimit)
	}
	return b, nil
}

func (l layout) Close() error { return l.root.Close() }

func (l layout) open(name string) (blob, error) {
	f, _, err := l.regular(name)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func compression(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		return "gzip"
	case bytes.HasPrefix(b, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return "zstd"
	case bytes.HasPrefix(b, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		return "xz"
	case len(b) >= 6 && bytes.HasPrefix(b, []byte("BZh")) && b[3] >= '1' && b[3] <= '9' && b[4] == 0x31 && b[5] == 0x41:
		return "bzip2" // "BZh", the block size, and the start of the first block (0x314159265359)
	}
	return ""
}

// outerEntry is a file of the archive: where its data is, or the link it is.
type outerEntry struct {
	off, size int64
	link      string
}

// indexOuter lists the files of the archive with the offset of their data, so any of them can be read
// later (docker save puts manifest.json after the layers).
func indexOuter(f *os.File) (map[string]outerEntry, error) {
	idx := map[string]outerEntry{}
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("this is not a tar archive: %w", err)
		}
		if len(idx) >= maxOuterEntries {
			return nil, fmt.Errorf("more than %d files in the archive: %w", maxOuterEntries, hostfs.ErrImageLimit)
		}
		var e outerEntry
		switch hdr.Typeflag {
		case tar.TypeReg:
			off, err := f.Seek(0, io.SeekCurrent) // tar reads no more than the header before the data
			if err != nil {
				return nil, err
			}
			e = outerEntry{off: off, size: hdr.Size}
		case tar.TypeSymlink:
			e = outerEntry{link: hdr.Linkname}
		default:
			continue // directories and the rest do not matter here
		}
		name, err := cleanName(hdr.Name)
		if err != nil || name == "/" {
			return nil, fmt.Errorf("the archive has a file named %q", hdr.Name)
		}
		name = strings.TrimPrefix(name, "/")
		if _, dup := idx[name]; dup {
			return nil, fmt.Errorf("the archive has %q twice", name)
		}
		idx[name] = e
	}
	if len(idx) == 0 {
		return nil, errors.New("the archive is empty")
	}
	return idx, nil
}

// resolveOuter follows links of the archive that stay inside it (docker save links shared layers).
func resolveOuter(idx map[string]outerEntry, name string) (string, outerEntry, error) {
	for range maxOuterLinks {
		e, ok := idx[name]
		if !ok {
			return "", outerEntry{}, fmt.Errorf("%q is not in the archive", name)
		}
		if e.link == "" {
			return name, e, nil
		}
		next := e.link
		if !path.IsAbs(next) {
			next = path.Join(path.Dir(name), next)
		}
		next, err := cleanName(next)
		if err != nil {
			return "", outerEntry{}, fmt.Errorf("%q links out of the archive", name)
		}
		name = strings.TrimPrefix(next, "/")
	}
	return "", outerEntry{}, fmt.Errorf("%q: too many links", name)
}

// readOuter returns a small file of the archive (a manifest, a configuration).
func readOuter(f *os.File, idx map[string]outerEntry, name string) ([]byte, error) {
	found, e, err := resolveOuter(idx, name)
	if err != nil {
		return nil, err
	}
	if e.size > maxJSON {
		return nil, fmt.Errorf("%q is %d bytes: %w", found, e.size, hostfs.ErrImageLimit)
	}
	return io.ReadAll(io.NewSectionReader(f, e.off, e.size))
}

type layerRef struct {
	name   string
	digest string // hex sha256 of the layer as stored, when the archive says
}

type plan struct {
	label        string
	fromRef      bool   // the label is a reference the archive names, not the file name
	configDigest string // "sha256:" and the hex of the image configuration: the image ID
	layers       []layerRef
	diffIDs      []string // hex sha256 of each layer unpacked, from the image configuration
	command      []string // see Image.Command
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	URLs        []string          `json:"urls"`
	Annotations map[string]string `json:"annotations"`
}

type imageConfig struct {
	OS     string          `json:"os"`
	Config json.RawMessage `json:"config"` // see commandOf
	RootFS struct {
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

// commandOf returns the ENTRYPOINT and CMD of an image configuration. Its shape does not refuse the image: Docker takes a
// string for a list of one, and what is neither is left out, because no container can run it.
func commandOf(config json.RawMessage) []string {
	var c struct{ Entrypoint, Cmd json.RawMessage }
	_ = json.Unmarshal(config, &c)
	var command []string
	for _, raw := range []json.RawMessage{c.Entrypoint, c.Cmd} {
		var words []string
		var word string
		if json.Unmarshal(raw, &word) == nil && word != "" {
			words = []string{word}
		} else {
			_ = json.Unmarshal(raw, &words) // a list with something else than strings keeps its strings
		}
		command = append(command, words...)
	}
	return command
}

// readPlan finds out which layers make the image, in which order, and what to check them against.
func readPlan(src source, fallbackLabel string) (*plan, error) {
	var p plan
	var configName string
	hasManifest, err := src.has("manifest.json")
	if err != nil {
		return nil, err
	}
	hasIndex, err := src.has("index.json")
	if err != nil {
		return nil, err
	}
	switch {
	case hasManifest:
		raw, err := src.read("manifest.json")
		if err != nil {
			return nil, err
		}
		var entries []struct {
			Config   string
			RepoTags []string
			Layers   []string
		}
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("manifest.json: %w", err)
		}
		if len(entries) != 1 {
			var tags []string
			for _, e := range entries {
				tags = append(tags, e.RepoTags...)
			}
			return nil, fmt.Errorf("the archive holds %d images (%q): save one image per archive", len(entries), tags)
		}
		e := entries[0]
		configName = e.Config
		p.label = fallbackLabel
		if len(e.RepoTags) > 0 && e.RepoTags[0] != "" && e.RepoTags[0] != "<none>:<none>" {
			p.label = e.RepoTags[0]
			p.fromRef = true
		}
		for _, l := range e.Layers {
			ref := layerRef{name: strings.TrimPrefix(path.Clean("/"+l), "/")}
			if hex, ok := blobHex(ref.name); ok {
				ref.digest = hex
			}
			p.layers = append(p.layers, ref)
		}
	case hasIndex:
		if err := readOCI(src, &p, &configName, fallbackLabel); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("this is not an image archive: it has neither manifest.json (docker save) nor index.json (OCI)")
	}
	p.label = sanitizeLabel(p.label)
	for _, l := range p.layers { // a missing layer is said before any is read; one that cannot be read, when it is
		if ok, err := src.has(l.name); err != nil || !ok {
			return nil, fmt.Errorf("a layer is missing from the image: %q", l.name)
		}
	}
	if configName == "" {
		return nil, errors.New("the image has no configuration")
	}
	raw, err := src.read(strings.TrimPrefix(path.Clean("/"+configName), "/"))
	if err != nil {
		return nil, fmt.Errorf("the image configuration: %w", err)
	}
	if hex, ok := blobHex(strings.TrimPrefix(path.Clean("/"+configName), "/")); ok && hex != sum(raw) {
		return nil, errors.New("the image configuration does not match its digest")
	}
	p.configDigest = "sha256:" + sum(raw)
	var cfg imageConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("the image configuration: %w", err)
	}
	if cfg.OS != "" && cfg.OS != "linux" {
		return nil, fmt.Errorf("the image is for %q: only linux images can be scanned", cfg.OS)
	}
	if len(cfg.RootFS.DiffIDs) != len(p.layers) {
		return nil, fmt.Errorf("the image configuration lists %d layers, the manifest %d", len(cfg.RootFS.DiffIDs), len(p.layers))
	}
	p.command = commandOf(cfg.Config)
	for _, d := range cfg.RootFS.DiffIDs {
		hex, ok := strings.CutPrefix(d, "sha256:")
		if !ok {
			return nil, fmt.Errorf("layer digest %q: only sha256 is supported", d)
		}
		p.diffIDs = append(p.diffIDs, hex)
	}
	return &p, nil
}

// readOCI reads an OCI layout: index.json names one manifest, the manifest names the layers.
func readOCI(src source, p *plan, configName *string, fallbackLabel string) error {
	raw, err := src.read("index.json")
	if err != nil {
		return err
	}
	var index struct {
		Manifests []descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		return fmt.Errorf("index.json: %w", err)
	}
	if len(index.Manifests) != 1 {
		return fmt.Errorf("index.json lists %d manifests: save one image, for one platform, per archive", len(index.Manifests))
	}
	d := index.Manifests[0]
	if strings.Contains(d.MediaType, "index") || strings.Contains(d.MediaType, "manifest.list") {
		return errors.New("the archive holds a multi-platform index: save the image for one platform")
	}
	mname, err := blobName(d.Digest)
	if err != nil {
		return err
	}
	mraw, err := src.read(mname)
	if err != nil {
		return err
	}
	if hex, _ := blobHex(mname); hex != sum(mraw) {
		return errors.New("the manifest does not match its digest")
	}
	var m struct {
		Config descriptor   `json:"config"`
		Layers []descriptor `json:"layers"`
	}
	if err := json.Unmarshal(mraw, &m); err != nil {
		return fmt.Errorf("the manifest: %w", err)
	}
	if *configName, err = blobName(m.Config.Digest); err != nil {
		return err
	}
	for _, l := range m.Layers {
		if len(l.URLs) > 0 {
			return errors.New("a layer is not in the archive (it has to be fetched from a URL)")
		}
		name, err := blobName(l.Digest)
		if err != nil {
			return err
		}
		hex, _ := blobHex(name)
		p.layers = append(p.layers, layerRef{name: name, digest: hex})
	}
	p.label = fallbackLabel
	// io.containerd.image.name holds the full reference; ref.name is often only a tag ("latest"), which is a label to
	// show but not a name for the image.
	for _, key := range []string{"io.containerd.image.name", "org.opencontainers.image.ref.name"} {
		if v := d.Annotations[key]; v != "" {
			p.label = v
			p.fromRef = strings.ContainsAny(v, ":/@") // a repository, or a tag with one
			break
		}
	}
	return nil
}

func blobName(digest string) (string, error) {
	hex, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hex) != 64 || strings.Trim(hex, "0123456789abcdef") != "" {
		return "", fmt.Errorf("digest %q: only sha256 is supported", digest)
	}
	return "blobs/sha256/" + hex, nil
}

// blobHex is the digest in the name of a blob of an OCI layout.
func blobHex(name string) (string, bool) {
	hex, ok := strings.CutPrefix(name, "blobs/sha256/")
	if !ok || len(hex) != 64 || strings.Trim(hex, "0123456789abcdef") != "" {
		return "", false
	}
	return hex, true
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// sanitizeLabel keeps the label printable: it goes into the report and onto terminals and CI logs.
func sanitizeLabel(s string) string {
	var out strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("._:/@+-", r):
			out.WriteRune(r)
		default:
			out.WriteByte('_')
		}
		if out.Len() >= 200 {
			break
		}
	}
	if out.Len() == 0 {
		return "image"
	}
	return out.String()
}

// cleanName makes a name from a tar header absolute and clean, like a container runtime reads it ("./a",
// "/a", "a//b" and "a/./b" are alike), and refuses one that climbs out of the image.
func cleanName(name string) (string, error) {
	if strings.ContainsRune(name, 0) {
		return "", errors.New("a name with a NUL byte")
	}
	var parts []string
	for _, c := range strings.Split(name, "/") {
		switch c {
		case "", ".":
		case "..":
			if len(parts) == 0 {
				return "", fmt.Errorf("%q climbs out of the image", name)
			}
			parts = parts[:len(parts)-1]
		default:
			parts = append(parts, c)
		}
	}
	return "/" + strings.Join(parts, "/"), nil
}

// state is what the layers share: the bounds are over the whole image.
type state struct {
	ctx     context.Context
	bytes   int64
	entries int
	buf     []byte // for hashing
}

// countReader bounds the decompressed bytes and stops when the scan is interrupted. pos is how much of the layer was read.
type countReader struct {
	r   io.Reader
	st  *state
	pos int64
}

func (c *countReader) Read(p []byte) (int, error) {
	if err := c.st.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(p)
	c.pos += int64(n)
	if c.st.bytes += int64(n); c.st.bytes > maxBytes {
		return n, fmt.Errorf("more than %d GiB unpacked: %w", maxBytes>>30, hostfs.ErrImageLimit)
	}
	return n, err
}

// applyLayer unpacks layer n into the builder and checks it against its digests. It reports whether the layer is
// compressed.
func applyLayer(r io.Reader, b *hostfs.ImageBuilder, st *state, n int, wantStored, wantUnpacked string) (packed bool, err error) {
	stored := sha256.New()
	unpacked := stored // of a layer that is not compressed, they are the same bytes
	br := bufio.NewReaderSize(io.TeeReader(r, stored), 64<<10)
	head, _ := br.Peek(8)
	u := &countReader{r: br, st: st}
	var lr io.Reader = u
	switch kind := compression(head); kind {
	case "":
	case "gzip":
		zr, err := gzip.NewReader(br)
		if err != nil {
			return false, fmt.Errorf("gzip: %w", err)
		}
		defer zr.Close()
		packed, unpacked = true, sha256.New()
		u.r = zr
		lr = io.TeeReader(u, unpacked)
	default:
		return false, fmt.Errorf("the layer is %s-compressed, which is not supported: save the image with gzip or uncompressed layers", kind)
	}
	tr := tar.NewReader(lr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, err
		}
		if st.entries++; st.entries > maxEntries {
			return false, fmt.Errorf("more than %d entries: %w", maxEntries, hostfs.ErrImageLimit)
		}
		if err := applyEntry(tr, hdr, b, st, contents{layer: n, off: u.pos}); err != nil {
			return false, err
		}
	}
	// What follows the end of the archive still counts: it is hashed, and it is bounded.
	if _, err := io.Copy(io.Discard, lr); err != nil {
		return false, err
	}
	if _, err := io.Copy(io.Discard, br); err != nil {
		return false, err
	}
	if wantStored != "" && hex.EncodeToString(stored.Sum(nil)) != wantStored {
		return false, errors.New("the layer does not match its digest")
	}
	if wantUnpacked != "" && hex.EncodeToString(unpacked.Sum(nil)) != wantUnpacked {
		return false, errors.New("the layer does not match the digest in the image configuration")
	}
	return packed, nil
}

func applyEntry(tr *tar.Reader, hdr *tar.Header, b *hostfs.ImageBuilder, st *state, at contents) error {
	if hdr.Typeflag == tar.TypeXGlobalHeader {
		return nil
	}
	abs, err := cleanName(hdr.Name)
	if err != nil {
		return err
	}
	if hdr.Uid < 0 || hdr.Gid < 0 || int64(hdr.Uid) > 1<<32-1 || int64(hdr.Gid) > 1<<32-1 {
		return fmt.Errorf("%q: an owner that is not a user ID", abs)
	}
	dir, base := path.Dir(abs), path.Base(abs)
	if abs != "/" && strings.HasPrefix(base, ".wh.") {
		switch {
		case base == ".wh..wh..opq":
			return b.Opaque(dir)
		case strings.HasPrefix(base, ".wh..wh."):
			return nil // the reserved names of AUFS
		case base == ".wh.":
			return errors.New("a whiteout of nothing")
		}
		return b.Whiteout(path.Join(dir, strings.TrimPrefix(base, ".wh.")))
	}
	e := hostfs.ImageEntry{Path: abs, Perm: uint32(hdr.Mode & 0o7777), UID: int64(hdr.Uid), GID: int64(hdr.Gid), ModTime: hdr.ModTime.UTC()}
	switch hdr.Typeflag {
	case tar.TypeDir:
		e.Type = hostfs.ImageDir
	case tar.TypeReg:
		e.Type, e.Size = hostfs.ImageFile, hdr.Size
		if err := addContents(tr, hdr, b, st, at, &e); err != nil {
			return fmt.Errorf("%q: %w", abs, err)
		}
	case tar.TypeSymlink:
		e.Type, e.Target = hostfs.ImageSymlink, hdr.Linkname
	case tar.TypeLink:
		target, err := cleanName(hdr.Linkname)
		if err != nil {
			return fmt.Errorf("%q: %w", abs, err)
		}
		e.Type, e.Target = hostfs.ImageHardlink, target
	case tar.TypeChar:
		e.Type, e.Special = hostfs.ImageSpecial, fs.ModeDevice|fs.ModeCharDevice
	case tar.TypeBlock:
		e.Type, e.Special = hostfs.ImageSpecial, fs.ModeDevice
	case tar.TypeFifo:
		e.Type, e.Special = hostfs.ImageSpecial, fs.ModeNamedPipe
	default:
		return fmt.Errorf("%q: an entry of type %q, which is not supported", abs, string(hdr.Typeflag))
	}
	if e.ModTime.Before(time.Unix(0, 0)) {
		e.ModTime = time.Unix(0, 0).UTC()
	}
	return b.Add(e)
}

// contents is where the contents of an entry begin: at offset off of the unpacked layer.
type contents struct {
	layer int
	off   int64
}

// addContents says where the contents of a regular file are, or keeps them (ADR 0027).
func addContents(tr *tar.Reader, hdr *tar.Header, b *hostfs.ImageBuilder, st *state, at contents, e *hostfs.ImageEntry) error {
	sparse, often := isSparse(hdr), hostfs.ImageReadOften(e.Path, hdr.Size)
	switch {
	case sparse && hdr.Size > hostfs.ImageKeepSize && !often, hdr.Size > maxContents: // often, at that size: a package database
		return nil // reads as too large
	case sparse && !b.Fits(hdr.Size):
		return fmt.Errorf("more than %d MiB of contents of sparse files: %w", hostfs.MaxImageContent>>20, hostfs.ErrImageLimit)
	case sparse, hdr.Size == 0, often && b.FitsAhead(hdr.Size):
		e.Keep, e.Data = true, make([]byte, hdr.Size)
		_, err := io.ReadFull(tr, e.Data)
		return err
	}
	h := sha256.New()
	if _, err := io.CopyBuffer(h, tr, st.buf); err != nil {
		return err
	}
	e.Stored = &hostfs.ImageStored{Layer: at.layer, Offset: at.off, Size: hdr.Size}
	h.Sum(e.Stored.Sum[:0])
	return nil
}

// isSparse reports whether the layer has only the parts of the file that are not zeros, with a map of them: what the
// layer has at one place is not its contents. (The older kind, tar.TypeGNUSparse, is not supported at all.)
func isSparse(hdr *tar.Header) bool {
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}
