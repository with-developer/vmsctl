//go:build e2e

// Package e2e runs vmsctl in containers of every supported distribution,
// as shipped (stock) and after harden.sh (hardened), and compares each result
// with a golden summary in testdata/. The SSH checks also run on the default
// configuration of the SSH server of each distribution (sshd). The stock images are scanned from their
// archives too, and so is that of Alpine. It needs Docker, and network access
// to pull the images and to install the hardening packages.
//
//	make e2e                                      # every case
//	make e2e E2E_RUN=debian-12 E2E_UPDATE=1       # one distribution, rewrite its goldens
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
)

var (
	update = flag.Bool("update", false, "rewrite the golden files")
	only   = flag.String("distro", "", "run the cases of one distribution only")
)

// distros are the supported distributions (docs/ROADMAP.md, v0.1 scope),
// pinned by digest so that a golden changes only when we change something.
var distros = []struct{ name, image string }{
	{"ubuntu-22.04", "ubuntu:22.04@sha256:076e7bf82319619f28dd0aa9c02ab34b055ad37100395b4f49a2ffba04fb5e11"},
	{"ubuntu-24.04", "ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852"},
	{"ubuntu-26.04", "ubuntu:26.04@sha256:6a06111c3b0a8600feadb270aec771dc239bf407b25625f93f44ab00e11f4d3c"},
	{"debian-12", "debian:12@sha256:d74df7598108a173a621eda4d58a2adbf850b2d9a9d81bc2cca1a6c21174a880"},
	{"debian-13", "debian:13@sha256:2dc419c6d7fe3dad0a2f9fd469c34cc90b0f9ba642d8fde837fe3d7d34a0e7f1"},
	{"rocky-9", "rockylinux/rockylinux:9@sha256:8101994123cf3d0a8fee517bee7f39e555c7d92bd2d9eb3303cc988a0eeed00f"},
	{"rocky-10", "rockylinux/rockylinux:10@sha256:827d37bc128288ccf160ee318bb3cb92d591164cb217e92f8bc61e3982ae1834"},
	{"almalinux-9", "almalinux:9@sha256:245f8aab832fe800aa42bdab5fad75ebbd8e0b4c9f24820a83c638b177857ae2"},
	{"almalinux-10", "almalinux:10@sha256:5a4b41a427c9717be8f4ac2a32aa22efbae5f9124fbcb79a6765394f312acfe8"},
	{"amazonlinux-2023", "amazonlinux:2023@sha256:3ccfbe800f864982b0a4e124a614b2382518cbd04b3c1cd35202bd46f392675b"},
	{"centos-7", "centos:7@sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4"},
}

// cases are what each distribution has to run: one that is left out by mistake
// would pass unseen, as the image scans did in CI (#593).
func cases(distro string) []string {
	if distro == alpineName {
		return []string{"image"}
	}
	return []string{"stock", "hardened", "sshd", "image"}
}

// ran has the cases that ran, as "debian-12 stock". It is shared because only TestMain sees the end of
// all the tests, those that never started included.
var ran sync.Map

// record notes, at the end of a test, that a case ran. One that was skipped did not.
func record(t *testing.T, distro, name string) {
	t.Cleanup(func() {
		if !t.Skipped() {
			ran.Store(distro+" "+name, true)
		}
	})
}

// all are the names of the distributions, Alpine included.
func all() []string {
	names := []string{alpineName}
	for _, d := range distros {
		names = append(names, d.name)
	}
	return names
}

// partial reports whether the command line leaves out tests on purpose.
func partial() bool {
	for _, name := range []string{"test.run", "test.skip", "test.list"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return true
		}
	}
	return false
}

func TestMain(m *testing.M) {
	flag.Parse()
	names := all()
	if *only != "" {
		if !slices.Contains(names, *only) {
			fmt.Fprintf(os.Stderr, "no distribution %q; there are %s\n", *only, strings.Join(names, ", "))
			os.Exit(1)
		}
		names = []string{*only}
	}
	code := m.Run()
	if code == 0 && !partial() {
		for _, name := range names {
			for _, c := range cases(name) {
				if _, ok := ran.Load(name + " " + c); !ok {
					fmt.Fprintf(os.Stderr, "%s: the case %q did not run\n", name, c)
					code = 1
				}
			}
		}
	}
	os.Exit(code)
}

// selected reports whether the cases of a distribution run.
func selected(name string) bool { return *only == "" || *only == name }

// TestEveryDistributionHasAJob keeps the matrix of the workflow in step with the distributions: each job
// runs one, so none of them would notice one that has no job.
func TestEveryDistributionHasAJob(t *testing.T) {
	workflow, err := os.ReadFile("../.github/workflows/e2e.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*distro: \[(.*)\]$`).FindSubmatch(workflow)
	if m == nil {
		t.Fatal("the workflow has no list of distributions")
	}
	jobs, want := strings.Split(string(m[1]), ", "), all()
	slices.Sort(jobs)
	slices.Sort(want)
	if !slices.Equal(jobs, want) {
		t.Errorf("the workflow has the jobs %v, want %v", jobs, want)
	}
}

func TestE2E(t *testing.T) {
	bin := buildVmsctl(t)
	for _, d := range distros {
		if !selected(d.name) {
			continue
		}
		for _, variant := range []string{"stock", "hardened"} {
			name := d.name + "-" + variant
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				record(t, d.name, variant)
				image := d.image
				if variant == "hardened" {
					image = buildVariant(t, d.name, d.image, variant)
				}
				scanImage := installed(t, bin, image, name)
				// Every profile for all systems is compared, kisa-2026 (the default) and essentials, and the STIGs: that of Ubuntu 22.04, and that of RHEL 9 on
				// a rebuild of it.
				profiles := []struct{ id, suffix string }{{"kisa-2026", ""}, {"essentials", "-essentials"}}
				if stig := map[string]string{"ubuntu-22.04": "stig-ubuntu2204", "rocky-9": "stig-rhel9"}[d.name]; stig != "" {
					profiles = append(profiles, struct{ id, suffix string }{stig, "-" + stig})
				}
				for _, profile := range profiles {
					got := summary(scan(t, scanImage, profile.id))
					compare(t, d.name, name+profile.suffix, got)
				}
			})
		}
	}
}

// TestE2EDefaultSSHD scans the SSH server of every distribution as its package configures it: no stock image has one, and
// the hardened ones have a configuration of their own. The golden has the statuses of the SSH checks. The archive of the
// same image, where no sshd -T tells the defaults, has to give them too, except for the lists of algorithms.
func TestE2EDefaultSSHD(t *testing.T) {
	bin, local := buildVmsctl(t), buildLocal(t)
	for _, d := range distros {
		if !selected(d.name) {
			continue
		}
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			record(t, d.name, "sshd")
			variant := buildVariant(t, d.name, d.image, "sshd")
			image, archive := installed(t, bin, variant, d.name+"-sshd"), saveLocal(t, variant)
			got := map[string]bool{}
			for _, profile := range []string{"kisa-2026", "essentials"} {
				live := map[string]engine.Status{}
				for _, c := range scan(t, image, profile).Checks {
					if strings.HasPrefix(c.ID, "ssh.") {
						got[fmt.Sprintf("%s %s\n", c.ID, c.Status)] = true
						live[c.Ref] = c.Status
					}
				}
				for _, c := range scanArchive(t, local, archive, profile).Checks {
					if want := live[c.Ref]; strings.HasPrefix(c.ID, "ssh.") && c.Status != want && (c.ID != "ssh.weak-algorithms" || c.Status != engine.StatusError) {
						t.Errorf("%s: %s in the image (%s), %s in its container", c.Ref, c.Status, c.Reason, want)
					}
				}
			}
			compare(t, d.name, d.name+"-sshd", strings.Join(slices.Sorted(maps.Keys(got)), ""))
		})
	}
}

// compare compares a summary with its golden, or rewrites it.
func compare(t *testing.T, distro, name, got string) {
	t.Helper()
	golden := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run make e2e E2E_RUN=%s E2E_UPDATE=1)", err, distro)
	}
	if got != string(want) {
		t.Errorf("the result differs from %s; review the change and run make e2e E2E_RUN=%s E2E_UPDATE=1\n%s", golden, distro, diff(string(want), got))
	}
}

// buildVmsctl builds vmsctl for the Docker server's architecture.
func buildVmsctl(t *testing.T) string {
	t.Helper()
	arch := strings.TrimSpace(run(t, "docker", "version", "--format", "{{.Server.Arch}}"))
	dir := t.TempDir()
	cmd := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(dir, "vmsctl"), "../cmd/vmsctl")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return dir
}

// buildVariant builds a variant of hardened.Dockerfile. They share the installed packages.
func buildVariant(t *testing.T, name, base, variant string) string {
	t.Helper()
	tag := "vmsctl-e2e/" + name + ":" + variant
	run(t, "docker", "build", "--quiet", "--target", variant, "--build-arg", "BASE="+base, "--tag", tag, "--file", "hardened.Dockerfile", ".")
	return tag
}

// installed returns image with vmsctl installed as a real host has it:
// /usr/local/bin/vmsctl, owned by root. A bind mount would show the
// builder's uid (1001 on CI runners), which the image does not know, as an
// unowned file.
func installed(t *testing.T, bin, image, name string) string {
	t.Helper()
	tag := "vmsctl-e2e/" + name + ":scan"
	dockerfile := "FROM " + image + "\nCOPY --chown=0:0 vmsctl /usr/local/bin/vmsctl\n"
	runInput(t, dockerfile, "docker", "build", "--quiet", "--tag", tag, "--file", "-", bin)
	return tag
}

// scan runs vmsctl in a container without network access and returns
// its result.
func scan(t *testing.T, image, profile string) *engine.Result {
	t.Helper()
	// Docker writes the name servers of the machine into /etc/resolv.conf otherwise, which a check counts.
	out := run(t, "docker", "run", "--rm", "--network", "none", "--dns", "192.0.2.1", "--hostname", "e2e-host",
		image, "/usr/local/bin/vmsctl", "scan", "--profile", profile, "--format", "json", "--fail-on", "none")
	var res engine.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("result: %v\n%.500s", err, out)
	}
	return &res
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	return runInput(t, "", name, args...)
}

// dockerSlots limits the docker commands that run at once: the subtests run
// in parallel, and many simultaneous package installs and image pulls
// exhaust mirrors and registry rate limits.
var dockerSlots = make(chan struct{}, 4)

// runInput runs a command with stdin and returns its standard output.
func runInput(t *testing.T, stdin, name string, args ...string) string {
	t.Helper()
	if name == "docker" {
		dockerSlots <- struct{}{}
		defer func() { <-dockerSlots }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String()
}

// archNames are the parts of a result that depend on the architecture the
// container runs on; the goldens hold the amd64 spelling.
var archNames = strings.NewReplacer("aarch64-linux-gnu", "x86_64-linux-gnu", ".aarch64", ".x86_64", "CentOS Linux 7 (AltArch)", "CentOS Linux 7 (Core)")

var spaces = regexp.MustCompile(`[ \t]+\n`)

// packageVersions are the version and architecture in the evidence of an installed package: the hardened images install what the
// repositories have on the day.
var packageVersions = regexp.MustCompile(`(packages\.installed\[[^]]*\] = \[\{)\S+ \S+ `)

// packageLines matches the line of a package in the database of dpkg, which depends on the packages that an architecture has: the
// goldens leave it out.
var packageLines = regexp.MustCompile(`(/var/lib/dpkg/status):\d+`)

// dockerMounts matches the file system type of the files that Docker mounts into a container, which is that of the machine it runs on.
var dockerMounts = regexp.MustCompile(`(/etc/(?:hostname|hosts|resolv\.conf) \(?)(?:ext4|xfs|btrfs)\b`)

// summary is the part of a result that the goldens compare: the OS, every
// control and check with its status, reason and evidence, and the
// collectors that did not see everything. Times, IDs and versions are left
// out.
// maxGoldenEvidence is how many evidence lines of a check the goldens keep.
const maxGoldenEvidence = 8

func summary(r *engine.Result) string {
	var b strings.Builder
	o := r.Host.OS
	fmt.Fprintf(&b, "os: %s (id %s, version %s, family %s, supported %v)\n", o.Name, o.ID, o.VersionID, o.Family, o.Supported)
	checks := map[string]engine.CheckResult{}
	for _, c := range r.Checks {
		checks[c.Ref] = c
	}
	// The kernel of a container, with its parameters and modules, and the processor are those of the machine that runs Docker (Docker Desktop, a
	// CI runner): the checks of them are tested by their own rule tests and collector tests, and their
	// results stay out of the goldens, which would otherwise differ from one machine to the next.
	only := func(c engine.ControlResult, areas ...string) bool {
		if len(c.Checks) == 0 {
			return false
		}
		for _, ref := range c.Checks {
			ok := false
			for _, a := range areas {
				ok = ok || strings.HasPrefix(checks[ref].ID, a)
			}
			if !ok {
				return false
			}
		}
		return true
	}
	kernel := func(c engine.ControlResult) bool {
		nx := slices.ContainsFunc(c.Checks, func(ref string) bool { return checks[ref].ID == "kernel.processor-nx" })
		return nx || only(c, "sysctl.", "kernel.module-blocked", "kernel.fips-enabled")
	}
	// The firewall and the automatic updates of a container are those of nobody: a container is not a host that has
	// them (an image, which is what is deployed, has no such checks: they do not apply to it), so their results stay out
	// of the goldens too, and the rule tests carry them.
	services := func(c engine.ControlResult) bool {
		return only(c, "firewall.", "updates.", "mac.", "accounts.faillock-directory-label")
	}
	for _, p := range r.Profiles {
		counts := map[engine.Status]int{}
		hostKernel, hostServices := 0, 0
		for _, c := range r.Controls {
			switch {
			case c.Profile != p.ID:
			case kernel(c):
				hostKernel++
			case services(c):
				hostServices++
			default:
				counts[c.Status]++
			}
		}
		fmt.Fprintf(&b, "profile %s revision %d:", p.ID, p.Revision)
		for _, st := range engine.Statuses() {
			if n := counts[st]; n > 0 {
				fmt.Fprintf(&b, " %s %d", st, n)
			}
		}
		if hostKernel > 0 {
			fmt.Fprintf(&b, " (and %d controls of the kernel of the host)", hostKernel)
		}
		if hostServices > 0 {
			fmt.Fprintf(&b, " (and %d controls of the firewall, updates and access control of a host)", hostServices)
		}
		b.WriteByte('\n')
	}
	for _, c := range r.Collectors {
		if c.Name == "sysctl" {
			continue // see above
		}
		if c.Status != "ok" || !c.Complete {
			fmt.Fprintf(&b, "collector %s: %s, complete %v %s %v\n", c.Name, c.Status, c.Complete, c.Error, c.Skipped)
		}
	}
	for _, c := range r.Controls {
		if services(c) {
			fmt.Fprintf(&b, "\n%s (the firewall, updates and access control of a host)\n", c.ID)
			for _, ref := range c.Checks {
				fmt.Fprintf(&b, "  %s\n", checks[ref].ID)
			}
			continue
		}
		if kernel(c) {
			fmt.Fprintf(&b, "\n%s (the kernel of the host)\n", c.ID)
			for _, ref := range c.Checks {
				fmt.Fprintf(&b, "  %s\n", checks[ref].ID)
			}
			continue
		}
		fmt.Fprintf(&b, "\n%s %s\n", c.ID, c.Status)
		for _, ref := range c.Checks {
			k := checks[ref]
			fmt.Fprintf(&b, "  %s %s", k.ID, k.Status)
			if k.Reason != "" {
				fmt.Fprintf(&b, ": %s", oneLine(k.Reason))
			}
			b.WriteByte('\n')
			// The first evidence lines only: a long list (every unit file of a
			// directory) differs between architectures, and its length is not
			// what the golden is for.
			for i, e := range k.Evidence {
				if i == maxGoldenEvidence {
					break
				}
				fmt.Fprintf(&b, "    - %s", oneLine(e.Text))
				if e.Source != "" {
					fmt.Fprintf(&b, "  [%s]", e.Source)
				}
				b.WriteByte('\n')
			}
			if len(k.Evidence) > maxGoldenEvidence || k.EvidenceOmitted > 0 {
				b.WriteString("    - …\n")
			}
		}
	}
	text := packageVersions.ReplaceAllString(archNames.Replace(b.String()), "$1")
	text = dockerMounts.ReplaceAllString(text, "${1}disk")
	return spaces.ReplaceAllString(packageLines.ReplaceAllString(text, "$1"), "\n")
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// diff shows the lines that differ, with a little context.
func diff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	var b strings.Builder
	shown := 0
	for i := 0; i < max(len(w), len(g)) && shown < 40; i++ {
		var wl, gl string
		if i < len(w) {
			wl = w[i]
		}
		if i < len(g) {
			gl = g[i]
		}
		if wl != gl {
			fmt.Fprintf(&b, "line %d:\n  want: %s\n  got:  %s\n", i+1, wl, gl)
			shown++
		}
	}
	return b.String()
}

// TestE2EImage scans the stock image of every distribution from its `docker save` archive
// (vmsctl scan --image-tar, ADR 0011) and compares the control and check statuses with those of the
// scan inside a running container: an image and the container made from it must agree.
func TestE2EImage(t *testing.T) {
	bin := buildLocal(t)
	for _, d := range distros {
		if !selected(d.name) {
			continue
		}
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			record(t, d.name, "image")
			archive := save(t, d.image)
			for _, profile := range []struct{ id, suffix string }{{"kisa-2026", ""}, {"essentials", "-essentials"}} {
				res := scanArchive(t, bin, archive, profile.id)
				if res.Scan.Target.Kind != "root" || !strings.HasPrefix(res.Scan.Target.Root, "image:") {
					t.Errorf("target = %+v", res.Scan.Target)
				}
				want, err := os.ReadFile(filepath.Join("testdata", d.name+"-stock"+profile.suffix+".golden"))
				if err != nil {
					t.Fatal(err)
				}
				if got, w := statuses(summary(res)), statuses(string(want)); got != w {
					t.Errorf("%s: the image and its container disagree:\n%s", profile.id, diff(w, got))
				}
			}
		})
	}
}

// alpine is scanned as an image only: it is not a supported distribution, but the most used base image,
// whose package database (apk) is read.
const alpineName, alpine = "alpine-3.22", "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

// TestE2EAlpineImage scans the stock Alpine image from its archive against a golden of its own.
func TestE2EAlpineImage(t *testing.T) {
	if !selected(alpineName) {
		t.Skip("not selected")
	}
	t.Run(alpineName+"-image", func(t *testing.T) {
		record(t, alpineName, "image")
		bin, archive := buildLocal(t), save(t, alpine)
		for _, profile := range []struct{ id, suffix string }{{"kisa-2026", ""}, {"essentials", "-essentials"}} {
			got := summary(scanArchive(t, bin, archive, profile.id))
			compare(t, alpineName, alpineName+"-image"+profile.suffix, got)
		}
	})
}

// buildLocal builds vmsctl for this machine, which scans archives.
func buildLocal(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "vmsctl")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, "../cmd/vmsctl")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// save pulls image and returns its `docker save` archive.
func save(t *testing.T, image string) string {
	t.Helper()
	run(t, "docker", "pull", "--quiet", image)
	return saveLocal(t, image)
}

// saveLocal returns the archive of an image that Docker has.
func saveLocal(t *testing.T, image string) string {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "image.tar")
	run(t, "docker", "save", "--output", archive, image)
	return archive
}

func scanArchive(t *testing.T, bin, archive, profile string) *engine.Result {
	t.Helper()
	out := run(t, bin, "scan", "--image-tar", archive, "--profile", profile, "--format", "json", "--fail-on", "none")
	var res engine.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("result: %v\n%.500s", err, out)
	}
	return &res
}

// statuses keeps the lines of a summary that hold a status of a control or a check.
func statuses(summary string) string {
	var keep []string
	for _, l := range strings.Split(summary, "\n") {
		if strings.HasPrefix(l, "U-") || strings.HasPrefix(l, "ES-") || (strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "    ")) {
			if i := strings.Index(l, ":"); i >= 0 {
				l = l[:i] // the reason can name the live system
			}
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}
