package hostfs

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// Host is everything vmsctl may use to observe one scan target.
type Host struct {
	// FS reads the target's files.
	FS FS
	// Runner runs the fixed commands; it refuses everything when the target
	// is not the running system.
	Runner Runner
	// Root is the target's root on the scanning system: "/" for the running
	// system, or the directory given with --root.
	Root string
	// Live is true when the target is the running system, so live state
	// (/proc, sockets, commands) describes it.
	Live bool
	// Mounts are the filesystems mounted at or below the target's root, as
	// seen by vmsctl when the target was opened; nil when unknown.
	Mounts []Mount
	// Image is true when the target is the filesystem of a container image (ADR 0011): nothing is mounted
	// in it and nothing of the scanner's system is in it, so the host-only exclusions do not apply.
	Image bool
	// Command is what a container of the image runs: its ENTRYPOINT and CMD. It can hold secrets, so nothing of its text
	// may get into facts, errors or logs.
	Command []string

	// Asset is the name an image goes by on a fleet server (ADR 0016), "" for the label: it is the host name of the scan, so
	// waivers by host name match what the server shows.
	Asset string
	label string // Image: what the report calls the host
	close func() error
}

// Hostname returns the target's hostname: the kernel's for the running
// system, otherwise the first name in /etc/hostname (hostname(5): lines
// starting with "#" are comments). It is "" when neither is available.
func (h *Host) Hostname() string {
	if h.Image {
		if h.Asset != "" {
			return h.Asset
		}
		return h.label
	}
	if h.Live {
		if name, err := os.Hostname(); err == nil {
			return name
		}
	}
	data, err := h.FS.ReadFile("/etc/hostname")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			return line
		}
	}
	return ""
}

// Close releases the host's resources.
func (h *Host) Close() error {
	if h.close == nil {
		return nil
	}
	return h.close()
}

// ReadWanted brings what a scan asked for and could not have yet: contents of an image that are still in its layers. When
// it returns true, what was collected before it says nothing about the host, and the scan has to be done again (ADR 0027).
func (h *Host) ReadWanted(ctx context.Context) (bool, error) {
	if f, ok := h.FS.(*ImageFS); ok {
		again, err := f.ReadWanted(ctx)
		if err != nil {
			return false, fmt.Errorf("%s: %w", h.Root, err)
		}
		return again, nil
	}
	return false, nil
}

// NewTestHost returns a Host backed by fsys and runner, for tests. With live
// false, the runner is replaced by one that refuses every command, as for a
// mounted root.
func NewTestHost(fsys FS, runner Runner, live bool) *Host {
	if !live || runner == nil {
		runner = unavailableRunner{reason: "not a live host"}
	}
	return &Host{FS: fsys, Runner: runner, Root: "/", Live: live}
}

// NewImageHost returns the Host of a container image: not live, no command can run, and the mount table is
// known to be empty. label names it in the report (an image reference or a file name).
func NewImageHost(fsys *ImageFS, label string) *Host {
	return &Host{
		FS: fsys, Runner: unavailableRunner{reason: "a container image is not a running system"},
		Root: "image:" + label, Mounts: []Mount{}, Image: true, label: label, close: fsys.Close,
	}
}
