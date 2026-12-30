package collect

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// sdkInit does what the init file of SDKMAN does to PATH.
const sdkInit = `if [ -z "$SDKMAN_DIR" ]; then
	export SDKMAN_DIR="$HOME/.sdkman"
fi
if [ -f "${SDKMAN_DIR}/etc/config" ]; then
	source "${SDKMAN_DIR}/etc/config"
fi
SAVED="$IFS"
IFS=$'\n'
scripts=($(find "${SDKMAN_DIR}/src" "${SDKMAN_DIR}/ext" -type f -name 'sdkman-*.sh'))
for f in "${scripts[@]}"; do
	source "$f"
done
IFS="$SAVED"
unset SAVED scripts f
LIST=$(<"${SDKMAN_DIR}/var/candidates")
IFS=',' read -a NAMES <<< "${LIST}"
for one in "${NAMES[@]}"; do
	dir="${SDKMAN_DIR}/candidates/${one}/current"
	if [[ -h "$dir" || -d "${dir}" ]]; then
		sdk_home "$one" "$dir"
		sdk_path "$dir"
	fi
done
export PATH
if [[ "$sdk_auto" == "true" ]]; then
	eval "$(sdk env)"
fi
`

const sdkPath = `function sdk_home() {
	local name="$1" upper
	if [ -n "$ZSH_VERSION" ]; then
		upper="${name:u}"
	elif [ "${BASH_VERSINFO[0]:-0}" -ge 4 ]; then
		upper="${name^^}"
	else
		upper="$(printf %s "$name" | tr '[:lower:]' '[:upper:]')"
	fi
	export "${upper}_HOME=$2"
}
function sdk_path() {
	local dir="$1"
	if [ -d "$dir/bin" ]; then
		dir="$dir/bin"
	fi
	[[ ":$PATH:" == *":$dir:"* ]] || PATH="${dir}:${PATH}"
}
`

func sdkFS(dir string) *hostfs.MemFS {
	return hostfs.NewMemFS().AddFile("/etc/profile", "PATH=/usr/bin:/bin\n", 0o644, 0, 0).
		AddDir(dir+"/ext", 0o755, 0, 0).AddFile(dir+"/bin/sdkman-init.sh", sdkInit, 0o644, 0, 0).
		AddFile(dir+"/src/sdkman-path.sh", sdkPath, 0o644, 0, 0).AddFile(dir+"/src/sdkman-main.sh", "function sdk() {\n\t:\n}\n", 0o644, 0, 0).
		AddFile(dir+"/etc/config", "sdk_auto=false\n", 0o644, 0, 0).AddFile(dir+"/var/candidates", "ant,java,kotlin\n", 0o644, 0, 0)
}

const sdkRC = "export SDKMAN_DIR=\"$HOME/.sdkman\"\n[[ -s \"$HOME/.sdkman/bin/sdkman-init.sh\" ]] && source \"$HOME/.sdkman/bin/sdkman-init.sh\"\n"

// What only looks like an array, or a file, of which the content is known never passes.
func TestShellEnvPathOfOtherLists(t *testing.T) {
	t.Parallel()
	const find = "IFS=$'\\n'; X=($(find \"/opt/s\" -type f -name '*.sh')); unset IFS"
	for _, tt := range []struct{ name, profile, bashrc, want string }{
		{"words of a file", "for d in $(<\"/etc/dirs\"); do PATH=$d:$PATH; done", "", "ERROR"},
		{"words of a file in a variable", "D=$(<\"/etc/dirs\"); for d in $D; do PATH=$d:$PATH; done", "", "ERROR"},
		{"a file with a blank, split at another character", "IFS=$'\\n'; D=$(<\"/etc/mydir\"); for d in $D; do PATH=$d:$PATH; done", "", "ERROR"},
		{"a file that is empty", "[ -n $(<\"/etc/empty\") ] && D=.\nPATH=$D:$PATH", "", "FAIL (conditional)"},
		{"a dot in a file", "D=$(<\"/etc/dot\"); PATH=$D:$PATH", "", "FAIL"},
		{"a directory in a file", "D=$(<\"/etc/dir\"); PATH=$D:$PATH", "", "PASS"},
		{"a file that is not there", "D=$(<\"/etc/none\"); PATH=$D:$PATH", "", "ERROR"},
		{"an array on some paths, exported", "export X=.\nif [ -n \"$Q\" ]; then " + find + "; fi", "PATH=${X:+$X:}$PATH", "ERROR"},
		{"text with a line end", "X=\"$(printf 'a:b')\n/opt/x\"; for d in \"${X[@]}\"; do PATH=$d:$PATH; done", "", "ERROR"},
		{"text with a line end, exported", "export X=\"$(printf 'a:b')\n/opt/x\"", "PATH=${X:+$X:}$PATH", "ERROR"},
		{"text with the byte of a list", "X=\"$(app)\x07/opt/x\"; for d in \"${X[@]}\"; do PATH=$d:$PATH; done", "", "ERROR"},
		{"a newer bash", "if [ \"${BASH_VERSINFO[0]:-0}\" -ge 5 ]; then D=/opt; else D=.; fi; PATH=$D:$PATH", "", "FAIL (conditional)"},
		{"any bash", "if [ \"${BASH_VERSINFO[0]:-0}\" -ge 4 ]; then D=/opt; else D=.; fi; PATH=$D:$PATH", "", "PASS"},
		{"a file that may go", "[ -f /etc/dot ] || D=.\nPATH=${D:-/opt}:$PATH", "", "FAIL (conditional)"},
		{"a file that is read", "if [ -f /opt/s/a.sh ]; then . /opt/s/a.sh; else D=.; fi\nPATH=${D:-/opt}:$PATH", "", "PASS"},
		{"a find that lists nothing", strings.Replace(find, "/opt/s", "/opt/none", 1) + "; [[ -v X ]] || D=.; PATH=${D:-/opt}:$PATH", "", "FAIL (conditional)"},
		{"an eval that changes an array", "IFS=, read -a N <<< \"/a,/b\"; eval 'N[1]=.'; for d in \"${N[@]}\"; do PATH=$d:$PATH; done", "", "ERROR"},
		{"mapfile that changes the list of a find", find + "; mapfile -t X < /etc/dirs; for d in \"${X[@]}\"; do PATH=$d:$PATH; done", "", "ERROR"},
		{"readarray that changes it", find + "; readarray -t X < /etc/dirs; for d in \"${X[@]}\"; do PATH=$d:$PATH; done", "", "ERROR"},
		{"mapfile that changes the list of a read", "IFS=, read -a N <<< \"/a,/b\"; mapfile -t N < /etc/dirs; for d in \"${N[@]}\"; do PATH=$d:$PATH; done", "", "ERROR"},
		{"mapfile with a value", "IFS=, read -a N <<< \"/a,/b\"; mapfile -ts 1 N < /etc/dirs; for d in \"${N[@]}\"; do PATH=$d:$PATH; done", "", "ERROR"},
		{"mapfile that sets another array", "IFS=, read -a N <<< \"/a,/b\"; mapfile -t M < /etc/dirs; for d in \"${N[@]}\"; do PATH=$d:$PATH; done", "", "PASS"},
		{"mapfile that changes a variable", "D=/opt; mapfile -t D < /etc/dirs; PATH=$D:$PATH", "", "ERROR"},
		{"read with a timeout", "D=/opt; read -t 5 D < /etc/dirs; PATH=$D:$PATH", "", "ERROR"},
		{"read of another variable, with a timeout in one", "D=/opt; read -t D X < /etc/dirs; PATH=$D:$PATH", "", "PASS"},
		{"read without an echo", "D=/opt; read -s D < /etc/dirs; PATH=$D:$PATH", "", "ERROR"},
		{"read with a value that looks like an option", "D=/opt; read -p -t D < /etc/dirs; PATH=$D:$PATH", "", "ERROR"},
		{"an array of directories", "IFS=, read -a N <<< \"/a,/b\"; for d in \"${N[@]}\"; do PATH=$d:$PATH; done", "", "PASS"},
		{"an array with a dot", "IFS=, read -a N <<< \"/a,.\"; for d in \"${N[@]}\"; do PATH=$d:$PATH; done", "", "FAIL (conditional)"},
		{"a dot of the round before", "IFS=, read -a N <<< \"z,a\"; D=/opt; for d in \"${N[@]}\"; do PATH=$D:$PATH; [ $d = z ] && D=.; done", "", "FAIL"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", tt.profile+"\n", 0o644, 0, 0).AddFile("/root/.bashrc", tt.bashrc+"\n", 0o644, 0, 0).
			AddFile("/etc/dirs", "/opt/a\n.\n", 0o644, 0, 0).AddFile("/etc/mydir", "/opt/my dir\n", 0o644, 0, 0).AddFile("/etc/empty", "", 0o644, 0, 0).
			AddFile("/etc/dot", ".\n", 0o644, 0, 0).AddFile("/etc/dir", "/opt/a\n", 0o644, 0, 0).AddFile("/opt/s/a.sh", "A=1\n", 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || pathVerdict(f) != tt.want {
			t.Errorf("%s: %s, want %s: %+v %v %v", tt.name, pathVerdict(f), tt.want, f.Value.(*ShellEnv).PathCurrentDir, f.Skipped, err)
		}
	}
}

func TestShellEnvPathOfSDKMAN(t *testing.T) {
	t.Parallel()
	const dir = "/root/.sdkman"
	file := func(name, text string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(dir+"/"+name, text, 0o644, 0, 0) }
	}
	initWith := func(from, to string) func(*hostfs.MemFS) {
		if !strings.Contains(sdkInit, from) {
			t.Fatalf("no %q", from)
		}
		return file("bin/sdkman-init.sh", strings.Replace(sdkInit, from, to, 1))
	}
	const find = `find "${SDKMAN_DIR}/src" "${SDKMAN_DIR}/ext" -type f -name 'sdkman-*.sh'`
	both := func(all ...func(*hostfs.MemFS)) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) {
			for _, f := range all {
				f(m)
			}
		}
	}
	dotLast := file("src/sdkman-a.sh", "[ -n \"$D\" ] && PATH=$D:$PATH\n")
	for _, tt := range []struct {
		name   string
		change func(*hostfs.MemFS)
		want   string
	}{
		{"as it is installed", func(*hostfs.MemFS) {}, "PASS"},
		{"names of 2020", initWith("sdkman-*.sh", "sdkman-*"), "PASS"},
		{"without ext", initWith(` "${SDKMAN_DIR}/ext"`, ` "${SDKMAN_DIR}/none"`), "PASS"},
		{"an extension", file("ext/sdkman-x.sh", "PATH=/opt/x:$PATH\n"), "PASS"},
		{"an extension in a directory", file("ext/a/b/sdkman-x.sh", "PATH=.:$PATH\n"), "FAIL (conditional)"},
		{"a dot", file("src/sdkman-x.sh", "PATH=.:$PATH\n"), "FAIL (conditional)"},
		{"a dot in a variable", file("src/sdkman-x.sh", "D=.\nPATH=$D:$PATH\n"), "FAIL (conditional)"},
		{"an empty entry", file("ext/sdkman-x.sh", "PATH=\"$SDKMAN_NONE:$PATH\"\n"), "FAIL (conditional)"},
		{"a dot from a file that may come first", both(dotLast, file("src/sdkman-z.sh", "D=.\n")), "FAIL (conditional)"},
		{"from one before that", both(file("src/sdkman-b.sh", "[ -n \"$E\" ] && D=$E\n"), dotLast, file("src/sdkman-z.sh", "E=.\n")), "FAIL (conditional)"},
		{"another function of the name", file("ext/sdkman-a.sh", "sdk_path() { D=.; PATH=$D:$PATH; }\n"), "FAIL (conditional)"},
		{"a dot in the function", file("src/sdkman-path.sh", strings.Replace(sdkPath, `PATH="${dir}:`, `D=.; PATH="$D:${dir}:`, 1)), "FAIL (conditional)"},
		{"a dot after the files", initWith("export PATH", "D=.; PATH=$D:$PATH"), "FAIL"},
		{"a dot in the list of candidates", file("var/candidates", "ant,java:.:x\n"), "FAIL (conditional)"},
		{"a dot in the config", file("etc/config", "sdk_auto=false; D=.; PATH=$D:$PATH\n"), "FAIL"},
		{"a file with another name", file("src/x.sh", "PATH=.:$PATH\n"), "PASS"},
		{"a link, which is no file", func(m *hostfs.MemFS) {
			m.AddFile("/opt/x.sh", "PATH=.:$PATH\n", 0o644, 0, 0).AddSymlink(dir+"/src/sdkman-x.sh", "/opt/x.sh")
		}, "PASS"},
		{"a file that is not understood", file("src/sdkman-x.sh", "PATH=/opt/x:$PATH\nfi\n"), "ERROR"},
		{"a file that sources what a command names", file("src/sdkman-x.sh", ". \"$(app)/env.sh\"\n"), "ERROR"},
		{"a name of two words", file("src/sdkman-x y.sh", ":\n"), "ERROR"},
		{"a name that is a pattern", file("src/sdkman-[x].sh", ":\n"), "ERROR"},
		{"a directory that cannot be listed", func(m *hostfs.MemFS) { m.SetError(dir+"/src", fs.ErrPermission) }, "ERROR"},
		{"too many files", func(m *hostfs.MemFS) {
			for k := range maxShellFiles {
				m.AddFile(fmt.Sprintf("%s/src/sdkman-%d.sh", dir, k), ":\n", 0o644, 0, 0)
			}
		}, "ERROR"},
		{"too many names", func(m *hostfs.MemFS) {
			for k := range 10 * maxShellFiles {
				m.AddFile(fmt.Sprintf("%s/ext/%d", dir, k), "", 0o644, 0, 0)
			}
		}, "ERROR"},
		{"no list of candidates", initWith("/var/candidates", "/var/none"), "ERROR"},
		{"the output of a command as the list", initWith(`$(<"${SDKMAN_DIR}/var/candidates")`, "$(sdk list)"), "ERROR"},
		{"links too", initWith(find, strings.Replace(find, "find ", "find -L ", 1)), "ERROR"},
		{"another depth", initWith("-type f", "-maxdepth 1 -type f"), "ERROR"},
		{"one more option", initWith("sdkman-*.sh'", "sdkman-*.sh' -newer x"), "ERROR"},
		{"what another command makes of the names", initWith("sdkman-*.sh'", "sdkman-*.sh' | sort"), "ERROR"},
		{"a directory that is not known", initWith(`"${SDKMAN_DIR}/ext"`, `"$(sdk ext)"`), "ERROR"},
		{"split another way", initWith(`IFS=$'\n'`, "IFS=/"), "ERROR"},
		{"find is a function", initWith("SAVED=", "find() { echo /opt/x.sh; }\nSAVED="), "ERROR"},
		{"find is an alias", initWith("SAVED=", "alias find='find -L'\nSAVED="), "ERROR"},
		{"one more element", initWith("for f in", "scripts+=(/opt/x.sh)\nfor f in"), "ERROR"},
		{"another element", initWith("for f in", "scripts[0]=/opt/x.sh\nfor f in"), "ERROR"},
		{"an array of two ways", initWith("for f in", "[ -n \"$X\" ] && scripts=(/opt/x.sh)\nfor f in"), "ERROR"},
		{"the array and another file", initWith(`"${scripts[@]}"`, `"${scripts[@]}" /opt/x.sh`), "PASS"},
		{"a dot from a file that may come first, before another file", both(initWith(`"${scripts[@]}"`, `"${scripts[@]}" /opt/x.sh`), dotLast, file("src/sdkman-z.sh", "D=.\n")), "FAIL (conditional)"},
		{"the first element", initWith("unset SAVED", "PATH=$scripts:$PATH; unset SAVED"), "ERROR"},
		{"an element more in the name", initWith("for f in", "scripts+=x\nfor f in"), "ERROR"},
		{"a name of an array that is not known", initWith("read -a NAMES", "read -a $NAMES"), "ERROR"},
		{"an empty name", file("var/candidates", "ant,,java\n"), "ERROR"},
		{"an array that is read-only", initWith("scripts=(", "readonly scripts\nscripts=("), "ERROR"},
	} {
		m := sdkFS(dir).AddFile("/root/.profile", ". ~/.bashrc\n", 0o644, 0, 0).AddFile("/root/.bashrc", sdkRC, 0o644, 0, 0)
		tt.change(m)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || pathVerdict(f) != tt.want {
			t.Errorf("%s: %s, want %s: %+v %v %v", tt.name, pathVerdict(f), tt.want, f.Value.(*ShellEnv).PathCurrentDir, f.Skipped, err)
		}
	}
}

// For all users: what one of them cannot read, or has at home, is told as for any file that is sourced.
func TestShellEnvPathOfSharedSDKMAN(t *testing.T) {
	t.Parallel()
	const dir, rc = "/usr/local/sdkman", "export SDKMAN_DIR=/usr/local/sdkman\n. /usr/local/sdkman/bin/sdkman-init.sh\n"
	for _, tt := range []struct {
		name, profile, file string
		perm                uint32
		want                string
	}{
		{"as it is installed", rc, "", 0o644, "PASS"},
		{"a dot", rc, "D=.\nPATH=$D:$PATH\n", 0o644, "FAIL (conditional)"},
		{"a dot for root alone", rc, "D=.\nPATH=$D:$PATH\n", 0o600, "FAIL (conditional)"},
		{"of each user", sdkRC, "", 0o644, "PASS"},
	} {
		m := sdkFS(dir).AddFile("/etc/profile", "PATH=/usr/bin:/bin\n"+tt.profile, 0o644, 0, 0)
		if tt.file != "" {
			m.AddFile(dir+"/ext/sdkman-x.sh", tt.file, tt.perm, 0, 0)
		}
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || pathVerdict(f) != tt.want {
			t.Errorf("%s: %s, want %s: %+v %v %v", tt.name, pathVerdict(f), tt.want, f.Value.(*ShellEnv).PathCurrentDir, f.Skipped, err)
		}
	}
}

// Neither the content of a file that $(<file) reads, nor a name that a find lists, gets into the facts.
func TestShellEnvPathOfListsHoldsNoValues(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile", "TOKEN=$(<\"/opt/token\")\nIFS=$'\\n'\nl=($(find \"/opt/$TOKEN\" -type f -name '*.sh'))\nfor f in \"${l[@]}\"; do . \"$f\"; done\nunset IFS\nPATH=$TOKEN:$PATH\n", 0o644, 0, 0).
		AddFile("/opt/token", "hunter2\n", 0o644, 0, 0).AddFile("/opt/hunter2/a.sh", "PATH=.:$PATH\nfi\n", 0o644, 0, 0).AddFile("/opt/hunter2/b.sh", "PATH=:$PATH\n", 0o644, 0, 0)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := json.Marshal(f)
	if err != nil || strings.Contains(string(facts), "hunter2") || len(f.Value.(*ShellEnv).PathCurrentDir) < 3 {
		t.Errorf("%s, %v", facts, err)
	}
	// Nor is a file read that vmsctl never reads.
	m.AddFile("/etc/profile", "X=$(<\"/etc/shadow\")\nPATH=/bin:$X\n", 0o644, 0, 0).AddFile("/etc/shadow", "hunter2\n", 0o600, 0, 0)
	if f, err := collect(t, shellEnvCollector{}, m); err != nil || pathVerdict(f) != "ERROR" {
		t.Errorf("shadow: %s, %v", pathVerdict(f), err)
	}
}
