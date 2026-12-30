package collect

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func aptConfOf(files map[string]string) *aptReader {
	m := hostfs.NewMemFS()
	for name, body := range files {
		m.AddFile(name, body, 0o644, 0, 0)
	}
	return readAptConf(context.Background(), m)
}

// Each want is what `apt-config dump` of apt 2.6.1 shows for the file; the parser was also compared with it on random files.
func TestAptConf(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, conf, item, want string }{
		{"a plain statement", `A::B "x";`, "a::b", "x"},
		{"without quotes", `A::B x;`, "A::B", "x"},
		{"strings are joined", `A::B "x" "y"  "z";`, "A::B", "x y z"},
		{"a block", "A {\n B \"x\";\n C { D \"y\"; };\n};", "A::C::D", "y"},
		{"a block with a value", `A "v" { B "x"; };`, "A", "v"},
		{"a mark in quotes", `A::B "x;{}//#/*y*/";`, "A::B", "x;{}//#/*y*/"},
		{"a comment after it", "A::B \"x\"; // A::B \"y\";", "A::B", "x"},
		{"a comment over lines", "/* A::B \"y\";\nA::B \"z\"; */ A::B \"x\";", "A::B", "x"},
		{"a name in hexadecimal", `A%3a%3aB "x";`, "A::B", "x"},
		{"cleared", "A::B \"x\";\n#clear A;", "A::B", "-"},
		{"cleared by its own name", "A::B \"x\";\n#clear A::B;", "A::B", "-"},
		{"set after it was cleared", "A::B \"y\";\n#clear A;\nA::B \"x\";", "A::B", "x"},
		{"an empty value", `A::B "";`, "A::B", ""},
	} {
		r := aptConfOf(map[string]string{aptConfFile: tt.conf})
		got, _, ok := r.root.setting(tt.item)
		if !ok {
			got = "-"
		}
		if got != tt.want || len(r.skipped) != 0 {
			t.Errorf("%s: %q, want %q (%v)", tt.name, got, tt.want, r.skipped)
		}
	}
}

func TestAptConfList(t *testing.T) {
	t.Parallel()
	r := aptConfOf(map[string]string{aptConfFile: "L { \"a\"; \"b\"; };\nL:: \"c\";\nL::name \"d\";\n"})
	var got []string
	for _, i := range r.root.list("L") {
		got = append(got, i.value+"@"+i.source)
	}
	if want := "a@/etc/apt/apt.conf:1 b@/etc/apt/apt.conf:1 c@/etc/apt/apt.conf:2 d@/etc/apt/apt.conf:3"; strings.Join(got, " ") != want {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestAptConfInclude(t *testing.T) {
	t.Parallel()
	r := aptConfOf(map[string]string{
		aptConfFile:       "#include \"/x/one\";\n#include \"/x/d/\";\n",
		"/x/one":          "A \"1\";\n",
		"/x/d/two":        "B \"2\";\n",
		"/x/d/three.save": "B \"3\";\n",
	})
	a, source, _ := r.root.setting("A")
	b, _, _ := r.root.setting("B")
	if a != "1" || source != "/x/one:1" || b != "2" || len(r.skipped) != 0 {
		t.Errorf("A %q (%s), B %q, %v", a, source, b, r.skipped)
	}
}

// What apt refuses, or what cannot be read, is not certain, and the message has no text of the file.
func TestAptConfErrors(t *testing.T) {
	t.Parallel()
	for name, conf := range map[string]string{
		"a missing semicolon":            "A \"hunter2\"\nB \"x\";\n",
		"a missing semicolon at the end": "A \"hunter2\"\n",
		"a block without a name":         "{ hunter2 \"x\"; };\n",
		"a directive that is unknown":    "#clearhunter2 A;\n",
		"no quote at the end":            "A \"hunter2;\n",
		"an include of nothing":          "#include \"/x/hunter2\";\n",
		"a relative include":             "#include \"hunter2\";\n",
		"an include of itself":           "#include \"/etc/apt/apt.conf\";\n",
		"a directive in a block":         "A { #clear hunter2; };\n",
		"not text":                       "A \"\x00hunter2\";\n",
		"a name that is too long":        strings.Repeat("hunter2", 200) + " \"x\";\n",
	} {
		r := aptConfOf(map[string]string{aptConfFile: conf})
		if len(r.skipped) != 1 || !strings.HasPrefix(r.skipped[0], "/") || strings.Contains(r.skipped[0], "hunter2") {
			t.Errorf("%s: %q", name, r.skipped)
		}
	}
	// The path of an #include is text of the file, also when it cannot be read.
	m := hostfs.NewMemFS().AddFile(aptConfFile, "#include \"/x/hunter2\";\n", 0o644, 0, 0).SetError("/x/hunter2", fs.ErrPermission)
	if r := readAptConf(context.Background(), m); len(r.skipped) != 1 || !strings.HasPrefix(r.skipped[0], "/etc/apt/apt.conf:1: ") || strings.Contains(r.skipped[0], "hunter2") {
		t.Errorf("an include that cannot be read: %v", r.skipped)
	}
	// A link that is not followed may be to a file that switches the updates off.
	m = hostfs.NewMemFS().AddFile("/srv/off", "A \"0\";", 0o644, 0, 0).AddSymlink("/etc/apt/apt.conf.d/99off", "/srv/off").SetOwner("/etc/apt/apt.conf.d/99off", 100000, 100000)
	if r := readAptConf(context.Background(), m); len(r.skipped) != 1 {
		t.Errorf("a link that cannot be followed: %v", r.skipped)
	}
	m = hostfs.NewMemFS().AddFile("/etc/apt/apt.conf.d/20x", "A \"1\";\n", 0o600, 0, 0).AddFile("/etc/apt/apt.conf.d/30x", "B \"1\";\n", 0o644, 0, 0)
	m.SetError("/etc/apt/apt.conf.d/20x", fs.ErrPermission)
	r := readAptConf(context.Background(), m)
	if _, _, ok := r.root.setting("B"); !ok || len(r.skipped) != 1 || !r.present {
		t.Errorf("a file that cannot be read: %v", r.skipped)
	}
}

// The same large file, again and again, does not fill the memory; nor does one statement that never ends.
func TestAptConfSize(t *testing.T) {
	t.Parallel()
	r := aptConfOf(map[string]string{aptConfFile: strings.Repeat("#include \"/x\";\n", 150), "/x": strings.Repeat("a;", 200<<10)})
	if len(r.skipped) != 1 || r.files > 5 {
		t.Errorf("%d files: %v", r.files, r.skipped)
	}
	if r := aptConfOf(map[string]string{aptConfFile: strings.Repeat("a\n", 400<<10)}); len(r.skipped) != 1 {
		t.Errorf("a long statement: %v", r.skipped)
	}
}

// A configuration that includes files without end is given up, not followed.
func TestAptConfIncludeLimit(t *testing.T) {
	t.Parallel()
	files := map[string]string{}
	for i := range maxAptIncludes + 10 {
		files[fmt.Sprintf("/etc/apt/apt.conf.d/%03d", i)] = "A \"1\";\n"
	}
	if r := aptConfOf(files); len(r.skipped) != 1 || strings.Contains(r.skipped[0], "apt stops") || r.files > maxAptIncludes+1 {
		t.Errorf("%d files: %v", r.files, r.skipped)
	}
}
