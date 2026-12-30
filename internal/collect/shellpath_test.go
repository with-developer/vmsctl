package collect

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// munge is the function of the /etc/profile of RHEL, with a removal at the end of the files.
const munge = `pathmunge () {
    case ":${PATH}:" in
        *:"$1":*)
            ;;
        *)
            if [ "$2" = "after" ] ; then
                PATH=$PATH:$1
            else
                PATH=$1:$PATH
            fi
    esac
}
`

// lfs are functions of the /etc/profile of Linux From Scratch.
const lfs = `pathremove () {
  local IFS=':'
  local NEWPATH
  local DIR
  local PATHVARIABLE=${2:-PATH}
  for DIR in ${!PATHVARIABLE} ; do
    if [ "$DIR" != "$1" ] ; then
      NEWPATH=${NEWPATH:+$NEWPATH:}$DIR
    fi
  done
  export $PATHVARIABLE="$NEWPATH"
}
pathprepend () {
  pathremove $1 $2
  local PATHVARIABLE=${2:-PATH}
  export $PATHVARIABLE="$1${!PATHVARIABLE:+:${!PATHVARIABLE}}"
}
pathappend () {
  pathremove $1 $2
  local PATHVARIABLE=${2:-PATH}
  export $PATHVARIABLE="${!PATHVARIABLE:+${!PATHVARIABLE}:}$1"
}
`

// pathVerdict is what env.path-current-dir makes of the facts.
func pathVerdict(f engine.Facts) string {
	for _, e := range f.Value.(*ShellEnv).PathCurrentDir {
		if !e.Last && e.Conditional {
			return "FAIL (conditional)"
		} else if !e.Last {
			return "FAIL"
		}
	}
	if !f.Complete || slices.Contains(f.Partial, "path_current_dir") {
		return "ERROR"
	}
	return "PASS"
}

// writtenFirst is the rule before #633: a PATH assignment, found by a pattern in
// the text of a line, with the current directory before another entry. It read
// "$X:$PATH" in ${X:+$X:}$PATH, and quotes in a value, as they are written.
func writtenFirst(env *ShellEnv) bool {
	return slices.ContainsFunc(env.Path, func(v ShellValue) bool {
		list := strings.Split(v.Value, ":")
		return !strings.ContainsAny(v.Value, "{\"'") && slices.ContainsFunc(list[:len(list)-1], func(e string) bool {
			return e == "" || !strings.HasPrefix(e, "/") && !strings.HasPrefix(e, "$") && !strings.HasPrefix(e, "~")
		})
	})
}

// What is written never passes, whatever following it finds: these all have it in PATH.
func TestShellEnvPathAsWritten(t *testing.T) {
	t.Parallel()
	const dot, reset = "PATH=.:$PATH\n", "PATH=/usr/bin:/bin"
	var deep strings.Builder
	for k := range 12 {
		fmt.Fprintf(&deep, "f%d() { f%d; }\n", k+1, k)
	}
	for _, tt := range []struct{ name, file, want string }{
		{"a variable of the session", `[ -z "$TMUX" ] && exec tmux` + "\n" + dot, "FAIL (conditional)"},
		{"another", `if [ -z "$TERM_PROGRAM" ]; then return; fi` + "\n" + dot, "FAIL (conditional)"},
		{"in the background", dot + reset + " &", "FAIL"},
		{"a list in the background", dot + "true && " + reset + " &", "FAIL"},
		{"a group in the background", dot + "{ " + reset + "; } &", "FAIL"},
		{"a function in the background", "f() { " + reset + "; }\n" + dot + "f &", "FAIL"},
		{"a return in the background", "return 0 &\n" + dot, "FAIL"},
		{"calls inside each other", "f0() { PATH=.:$PATH; }\n" + deep.String() + "f12", "ERROR"},
		{"calls inside each other, in a variable", "D=.\nf0() { PATH=$D:$PATH; }\n" + deep.String() + "f12", "ERROR"},
		{"parentheses without blanks", "X=1; D=.\n[[ ($X == 1 || $X == 2) && -n $HOME ]] && PATH=$D:$PATH", "FAIL"},
		{"operators without blanks", "X=1; D=.\n[[ -n $X&&($X == 1) ]] && PATH=$D:$PATH", "FAIL"},
		{"a pattern that is negated", "X=2; D=.\n[[ !($X == 1) ]] && PATH=$D:$PATH", "FAIL (conditional)"},
		{"parentheses of a regular expression", "X=1; D=.\n[[ $X =~ ^(1|2)$ && -n $X ]] && PATH=$D:$PATH", "FAIL (conditional)"},
		{"a comment after a semicolon", "X=1;# don't\n" + dot, "FAIL"},
		{"the end of a here-document, with a blank", dot + "cat <<EOF\nEOF \n" + reset + "\nEOF", "FAIL"},
		{"the end of a here-document, indented", dot + "cat <<EOF\n  EOF\n" + reset + "\nEOF", "FAIL"},
		{"the end of a here-document, after tabs", "cat <<-EOF\n\t" + reset + "\n\tEOF\n" + dot, "FAIL"},
		{"commands of another shell", dot + "bash <<EOF\n" + reset + "\nEOF", "FAIL"},
		{"out of two loops", dot + "for a in 1; do for b in 1; do break 2; done; " + reset + "; done", "ERROR"},
		{"the next round of the outer loop", dot + "for a in 1; do for b in 1; do continue 2; done; " + reset + "; done", "ERROR"},
		{"eval of a function", "f() { PATH=.:$PATH; }\neval f", "ERROR"},
		{"eval of a function, in a variable", "D=.\nf() { PATH=$D:$PATH; }\neval f", "ERROR"},
		{"a command in a variable", `cmd="export PATH=.:/bin"; $cmd`, "ERROR"},
		{"a file in a command in a variable", `cmd=". /opt/x.sh"; $cmd`, "ERROR"},
		{"another name for export", "alias setp=export\nsetp PATH=.:/bin", "ERROR"},
		{"another name for source", "alias inc=.\ninc /opt/x.sh", "ERROR"},
		{"another name that is not used", "alias reload='. ~/.bashrc' ls='ls --color'\nls", "PASS"},
		{"a pattern in a variable", "P='a*'; D=.\ncase abc in $P) PATH=$D:$PATH;; esac", "FAIL (conditional)"},
		{"a pattern that ends in a star", "D=.\ncase 'a*' in a\\*) PATH=$D:$PATH;; esac\ncase ab in a\\*) PATH=/bin;; esac", "FAIL"},
		{"patterns in any case", "shopt -s nocasematch; D=.\ncase ABC in abc) PATH=$D:$PATH;; esac", "ERROR"},
		{"kept by a function", "f() { SAVED=$PATH; }\nPATH=.:$PATH f\nPATH=$SAVED", "ERROR"},
		{"kept by a file", "PATH=.:$PATH . /opt/x.sh\nPATH=$SAVED", "ERROR"},
		{"a variable for a function", "D=/opt/a\nf() { PATH=$D:$PATH; }\nD=. f", "FAIL"},
		{"a variable for a function, and after it", "D=/opt/a\nf() { :; }\nD=. f\nPATH=$D:$PATH", "PASS"},
		{"what may fail", "D=.\nexport 1x=2 || PATH=$D:$PATH; set -o none || PATH=$D:$PATH; shift || PATH=$D:$PATH; alias none || PATH=$D:$PATH", "FAIL (conditional)"},
		{"a redirection that fails", "D=.\n: > /none/x || PATH=$D:$PATH", "FAIL (conditional)"},
		{"a block that does not run", "D=.\n{ :; } > /none/x || PATH=$D:$PATH", "FAIL (conditional)"},
		{"a condition that does not run", "D=.\n[[ -n $HOME ]] > /none/x || PATH=$D:$PATH", "FAIL (conditional)"},
		{"a redirection alone", "D=.\n> /none/x || PATH=$D:$PATH", "FAIL (conditional)"},
		{"a function that does not run", "D=.\nf() { :; } < /none/x\nf || PATH=$D:$PATH", "FAIL (conditional)"},
		{"redirections that do not fail", "D=.\n{ :; } > /dev/null 2>&1 || PATH=$D:$PATH\n[[ -n $HOME ]] 2>&- || PATH=$D:$PATH", "PASS"},
		{"a redirection after a condition", "D=.\n[[ -n $HOME ]]>/dev/null && PATH=$D:$PATH", "FAIL"},
		{"a comparison without blanks", "D=.; a=2; b=1\n[[ $a<$b ]] || PATH=$D:$PATH", "FAIL (conditional)"},
		{"a hash in a regular expression", "D=.\n[[ x =~ ^[[:space:]]*(#|$) ]] && X=1\nPATH=$D:$PATH\n[[ -n $Y ]] && Z=1", "FAIL"},
		{"a slash in a variable of the session", `D=.; case $TERM in */*) ;; *) PATH=$D:$PATH;; esac`, "FAIL (conditional)"},
		{"a pattern in a variable, after quotes", `P='b*'; D=.; case abc in "a"$P) PATH=$D:$PATH;; esac`, "FAIL (conditional)"},
		{"an extended pattern in a variable", "P='@(abc|x)'; D=.; [[ abc == $P ]] && PATH=$D:$PATH", "FAIL (conditional)"},
		{"quotes around a pattern in a variable", `P='b*'; D=.; [[ 'b*' == "$P" ]] && PATH=$D:$PATH`, "FAIL"},
		{"eval of a here-document", "eval \"$(cat <<'EOF'\nexport PATH=.:/usr/bin\nEOF\n)\"", "ERROR"},
		{"names in arguments", "u() { unset -v \"$@\"; }\nu GLOBIGNORE", "PASS"}, // bash-completion of Debian 13
		{"a name that is not known", "D=/opt/a\nunset $(echo D)\nPATH=$PATH:$D", "ERROR"},
		{"eval that defines a function", "g() { :; }\neval 'f() { g; }'", "PASS"},
		{"eval of a function that it defined", "D=.\ng() { PATH=$D:$PATH; }\neval 'f() { g; }'\nf", "ERROR"},
		{"eval of a function after another command", "D=.\nf() { PATH=$D:$PATH; }\neval 'true; f'", "ERROR"},
		{"names in braces", "D=.\nexport {PATH,X}=$D:/usr/bin", "ERROR"},
		{"longer names in braces", "D=.\nexport {LD_LIBRARY_PATH,MANPATH}=$D:/x", "PASS"},
		{"names in braces, exported", "PATH=/usr/bin:/bin\nexport {PATH,MANPATH}", "PASS"},
		{"other names in braces", "D=.\nexport {A,B}=$D:/usr/bin", "PASS"},
		{"eval of a name in a variable", "k=PATH; v=.:/usr/bin\neval 'export \"$k=$v\"'", "ERROR"},
		{"eval of a name that a file tells", "while read -r k v; do eval \"export $k=$v\"; done < /etc/x", "ERROR"},
		{"eval of another name in a variable", "k=EDITOR; v=.:/usr/bin\neval 'export \"$k=$v\"'; eval \"export $k=$v\"", "PASS"},
		{"a missing command before PATH is set again", "D=.\nPATH=$D:$PATH\ntrue &; true\nPATH=/usr/bin:/bin", "ERROR"},
		{"eval of a file after another word", "cmd='command . /opt/x.sh'; $cmd", "ERROR"},
		{"nothing before a command", "RUN=; D=.\n$RUN export PATH=$D:$PATH", "ERROR"},
		{"a status over 255", "D=.\nf() { return 256; }\nf && PATH=$D:$PATH", "FAIL"},
		{"arguments joined by IFS", `f() { local IFS=:; PATH="$*:$PATH"; }` + "\nf /opt/a '' /opt/b", "ERROR"},
		{"two loops on a line", "for i in /etc/profile.d/none*.sh; do :; done; for d in . /opt/a; do PATH=$d:$PATH; done", "FAIL"},
		{"with a quote before it", `PATH="/opt/a":.:$PATH ls`, "ERROR"},
		{"a word for a variable that is not set", "f() { PATH=${X:-.}:$PATH; }", "ERROR"},
		{"added in a function", "f() { PATH+=:.:/x; }", "ERROR"},
		{"many variables", "PATH=$PATH:$M2:$ANT:$GRADLE:$SCALA:${JAVA_HOME:+$JAVA_HOME/bin:}/opt/x/bin", "FAIL (conditional)"},
		{"many variables before it", "PATH=$M2:$ANT:$GRADLE:$SCALA:$JAVA_HOME/bin:$PATH", "FAIL (conditional)"},
		{"many variables after a dot", "D=.; PATH=$D:$PATH:$M2:$ANT:$GRADLE:$SCALA:$JAVA_HOME/bin", "FAIL (conditional)"},
		{"many variables that may be missing", "PATH=${A:+$A:}${B:+$B:}${C:+$C:}${D:+$D:}${E:+$E:}${F:+$F:}$PATH", "PASS"},
		{"a value that is too long", "D=.:/" + strings.Repeat("a", maxTextLen) + "\nPATH=$D/bin:$PATH", "ERROR"},
		{"one of an array", "A=(/a .)\nPATH=${A[1]}/bin:$PATH", "ERROR"},
		{"a word for one of an array", "PATH=${arr[0]:-.:/opt}/bin:$PATH", "FAIL (conditional)"},
		{"a word for one of an array, in a function", "f() { PATH=${arr[0]:-.:/opt}/bin:$PATH; }", "ERROR"},
		{"put before PATH", `PATH="${PATH/#/.:}/x:/opt/x/bin"`, "ERROR"},
		{"put into a variable", `X=/opt/a; PATH=${X/\/opt/.:}/bin:$PATH`, "ERROR"},
		{"cut from a variable", "X=.; PATH=${X%:}/bin:$PATH", "FAIL"},
		{"cut from a variable, without a colon", "X=./a; PATH=${X%/*}/bin:$PATH", "FAIL"},
		{"cut from the start of a variable", "X=/opt/./b; PATH=${X#/opt/}/bin:$PATH", "ERROR"},
		{"the directory of a directory", "X=/opt/a; PATH=${X%/*}/bin:$PATH", "PASS"},
		{"the output of a command with a colon", `PATH="$(echo /a:.)/bin:$PATH"`, "ERROR"},
		{"a function that takes a directory out", `pathrm() { PATH="$(echo "$PATH" | sed -e 's;:/foo;;')"; }`, "PASS"},
		{"a colon in what is not known", "read -r X < /none; D=.; case $X in *:*) ;; *) PATH=$D:$PATH;; esac", "FAIL (conditional)"},
		{"a colon in what is cut", "V=1.2.3; D=.; case ${V%.*} in *:*) ;; *) PATH=$D:$PATH;; esac", "FAIL (conditional)"},
		{"two texts that are not known", `read -r a b < /none; D=.; [ -n "$a$b" ] || PATH=$D:$PATH`, "FAIL (conditional)"},
		{"a name that read sets", `read -r k < /none; D=.; export "$k=$D:/bin"`, "ERROR"},
		{"a version", "V=3.11.2; PATH=/opt/a-${V%.*}/bin:/opt/b-${V//./_}/bin:/opt/${V##*.}/bin:$PATH", "PASS"},
		{"a loop that is not about PATH", `while true; do pad="$pad-"; [ ${#pad} -ge 80 ] && break; done`, "PASS"},
		{"a loop that ends late", "D=/a; n=; while true; do n=${n}x; [ ${#n} -ge 80 ] && { D=.; break; }; done; PATH=$D:$PATH", "FAIL"},
		{"the words of an array", `a=(x .); f() { [ -n "$2" ] && PATH=$2:$PATH; }; f "${a[@]}"`, "ERROR"},
		{"the words after the first", `f() { [ -n "$2" ] && PATH=$2:$PATH; }; g() { f "${@:2}"; }; g a b .`, "ERROR"},
		{"names in the current directory", "for d in *; do PATH=$d/bin:$PATH; done", "ERROR"},
		{"names in the current directory, after another", "for d in *; do PATH=$PATH:/opt/$d/bin; done", "PASS"},
		{"cut from a variable that is not set", "PATH=${X%/}bin:$PATH", "FAIL (conditional)"},
		{"the name of a directory of the session", "PATH=${X:+${X##*/}/bin:}$PATH", "ERROR"},
		{"after a PATH that is not known", ". \"$(app)/env.sh\"\nPATH=$PATH/bin", "ERROR"},
		{"all that is cut", "X=/a; PATH=${X%/*}bin:$PATH", "FAIL"},
		{"the directory of a program", "X=/opt/a/java; PATH=${X%/*}:$PATH", "PASS"},
		{"what printf sets", "printf -v D '%s' .:/a\nPATH=$D/bin:$PATH", "ERROR"},
		{"braces", "for d in {.,/opt}; do PATH=$d/bin:$PATH; done", "ERROR"},
		{"arguments that are split again", "set -- '/a .'\nfor d in $*; do PATH=$d:$PATH; done", "ERROR"},
		{"arguments joined into one", "set -- /a .\nfor d in \"$*\"; do PATH=$d:$PATH; done", "PASS"},
		{"how bash was started", `D=.; [ "$BASH" = /bin/bash ] || PATH=$D:$PATH`, "FAIL (conditional)"},
		{"a shell that is not sh", `D=.; [ "$BASH" != /bin/sh ] || PATH=$D:$PATH`, "PASS"},
		{"a list that may be empty", "for d in $JDK_DIRS; do JAVA_HOME=$d; done; PATH=$JAVA_HOME:$PATH", "FAIL (conditional)"},
		{"a list that may be empty, after an empty value", "P=; for d in $EXTRA_DIRS; do P=$d; done; PATH=$P:$PATH", "FAIL (conditional)"},
		{"a list that is there", "P=; for d in /opt/a /opt/b; do P=$d; done; PATH=$P:$PATH", "PASS"},
		{"a list with commas", "DIRS=/opt/a/bin,.,/opt/b/bin; IFS=,; for d in $DIRS; do PATH=$PATH:$d; done; unset IFS", "ERROR"},
		{"a list with bars, in a function", "f() { local IFS='|' d; for d in $1; do PATH=$PATH:$d; done; }; f '/opt/a|.|/opt/b'", "ERROR"},
		{"a list with colons, one that is not known", "DIRS=$(dirs); IFS=';'; for d in $DIRS; do PATH=$PATH:$d; done; PATH=$PATH:/z", "ERROR"},
		{"a list without what splits it", "DIRS=/opt/a/bin; IFS=,; for d in $DIRS; do PATH=$PATH:$d; done; unset IFS", "PASS"},
		{"a list after IFS is unset", "DIRS='/opt/a /opt/b'; unset IFS; for d in $DIRS; do PATH=$PATH:$d; done", "PASS"},
		{"words cut from a text", `LIST="python node ."; for d in /opt/${LIST#python }; do PATH=$PATH:$d; done; PATH=$PATH:/z`, "ERROR"},
		{"words in small letters", `T="A . B"; for d in /opt/${T,,}; do PATH=$PATH:$d; done`, "ERROR"},
		{"words with more between them", `T="a . b"; for d in /opt/${T// /  }; do PATH=$PATH:$d; done`, "ERROR"},
		{"words that a replacement makes", `T=a,.,b; for d in /opt/${T//,/ }; do PATH=$PATH:$d; done`, "ERROR"},
		{"what is left between texts that are not known", "eval \"$(true)\"; V=v.; PATH=$FOO${V#v}:$PATH", "ERROR"},
		{"what is left after a command", "X=a.; PATH=$(true)${X#a}:$PATH", "ERROR"},
		{"what is left after a command, in a directory", "X=a.; PATH=$(true)${X#a}/bin:$PATH", "ERROR"},
		{"the count of a loop", `D=.; for ((i=1;i<3;i++)); do [ "$i" = 1 ] && PATH=$D:$PATH; done`, "FAIL (conditional)"},
		{"the count of a loop, set before", `D=.; i=0; for ((i=1;i<3;i++)); do [ "$i" = 1 ] && PATH=$D:$PATH; done`, "FAIL (conditional)"},
		{"a sum that sets a variable", "n=0; : $((n+=1)); D=/a; [ $n -eq 1 ] && D=.; PATH=$D:$PATH", "FAIL (conditional)"},
		{"a sum in quotes", `n=0; echo "x$((++n))" > /dev/null; D=/a; [ $n -eq 1 ] && D=.; PATH=$D:$PATH`, "FAIL (conditional)"},
		{"a sum in a test", "n=0; D=.; [ $((n+=1)) -gt 5 ] || [ $n -eq 0 ] || PATH=$D:$PATH", "FAIL (conditional)"},
		{"a sum that sets nothing", "D=/a; n=2; m=$((n+1)); for ((i=0;i<${#D};i++)); do :; done; [ $n -ge 2 ] || D=.; PATH=$D:$PATH", "PASS"},
		{"the length of a directory", "D=.; for ((i=0;i<${#D};i++)); do :; done; PATH=$D/bin:$PATH", "FAIL"},
		{"a subshell that looks like a sum", "D=.; X=$((D=/a; echo) | cat); PATH=$D/bin:$PATH", "FAIL (conditional)"},
		{"more words than are followed", "f() { PATH=" + strings.Repeat("${X:-/a}", 70) + "; }", "ERROR"},
	} {
		if f, env := profileFacts(t, tt.file); pathVerdict(f) != tt.want {
			t.Errorf("%s: %s, want %s: %+v %v", tt.name, pathVerdict(f), tt.want, env.PathCurrentDir, f.Skipped)
		}
	}
}

// The note for what is not known names the assignment that made it so.
func TestShellEnvPathNoteOfUnknown(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"X=1\nwhile read -r p; do PATH=\"$PATH:$p\"; done < /etc/paths\nunset X", "X=1\nfor p in $(list); do PATH=$p:$PATH; done\nunset X"} {
		f, _ := profileFacts(t, file)
		if want := []string{"/etc/profile.d/a.sh:2" + unreadNote("PATH")}; !slices.Equal(f.Skipped, want) {
			t.Errorf("%q: %q, want %q", file, f.Skipped, want)
		}
	}
}

// root's .bashrc is read by the shells in a login shell, whether or not there is a file for that one.
func TestShellEnvPathOfBashrcAlone(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile", "umask 022\n", 0o644, 0, 0).AddFile("/root/.bashrc", "D=.\nPATH=$D:$PATH\n", 0o644, 0, 0)
	if f, err := collect(t, shellEnvCollector{}, m); err != nil || pathVerdict(f) != "FAIL" {
		t.Errorf("%s, %v, %v", pathVerdict(f), f.Skipped, err)
	}
}

// What /usr/share/bash-completion/bash_completion of CentOS 7 (bash-completion-2.1-8.el7) does with other files.
func TestShellEnvPathOfOldCompletion(t *testing.T) {
	t.Parallel()
	const completion = `: ${BASH_COMPLETION_COMPAT_DIR:=/etc/bash_completion.d}
readonly BASH_COMPLETION_COMPAT_DIR
_blacklist_glob='@()'
_backup_glob='@(#*#|*@(~|.@(bak|orig|rej|swp|dpkg*|rpm@(orig|new|save))))'
# source compat completion directory definitions
if [[ -d $BASH_COMPLETION_COMPAT_DIR && -r $BASH_COMPLETION_COMPAT_DIR && \
    -x $BASH_COMPLETION_COMPAT_DIR ]]; then
    for i in $(LC_ALL=C command ls "$BASH_COMPLETION_COMPAT_DIR"); do
        i=$BASH_COMPLETION_COMPAT_DIR/$i
        [[ ${i##*/} != @($_backup_glob|Makefile*|$_blacklist_glob) \
            && -f $i && -r $i ]] && . "$i"
    done
fi
unset i _blacklist_glob
`
	m := hostfs.NewMemFS().AddFile("/etc/profile", "DIR=/usr/share/bash-completion\n. $DIR/bash_completion\n", 0o644, 0, 0).
		AddFile("/usr/share/bash-completion/bash_completion", completion, 0o644, 0, 0)
	for _, tt := range []struct{ file, want string }{
		{"", "PASS"}, // no directory
		{"# bash completion for yum-utils\n_yu_repo() { :; }\n", "PASS"},
		{"D=.\nPATH=$D:$PATH\n", "FAIL (conditional)"},
	} {
		if tt.file != "" {
			m.AddFile("/etc/bash_completion.d/yum-utils.bash", tt.file, 0o644, 0, 0)
		}
		if f, err := collect(t, shellEnvCollector{}, m); err != nil || pathVerdict(f) != tt.want {
			t.Errorf("%q: %s, want %s; %v, %v", tt.file, pathVerdict(f), tt.want, f.Skipped, err)
		}
	}
}

// Every case was compared with the PATH of `bash -lic` for root and for a user on Debian 12 and Rocky Linux 9.
func TestShellEnvPathCurrentDir(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		files []string
		want  string
	}{
		// The value as it is written.
		{"first", []string{"PATH=.:$PATH"}, "FAIL"},
		{"first, with a slash", []string{"PATH=./:$PATH"}, "FAIL"},
		{"last", []string{"export PATH=$PATH:."}, "PASS"},
		{"an empty entry first", []string{"PATH=:$PATH"}, "FAIL"},
		{"an empty entry last", []string{"PATH=$PATH:"}, "PASS"},
		{"an empty entry in the middle", []string{"PATH=/opt/a::$PATH"}, "FAIL"},
		{"a relative directory", []string{"PATH=bin:$PATH"}, "FAIL"},
		{"a home directory", []string{"PATH=~/bin:$HOME/bin:$PATH:~"}, "PASS"},
		{"the directory /.", []string{"PATH=/.:$PATH"}, "PASS"},
		// What follows quotes, and other ways to assign.
		{"after a quoted part", []string{`export PATH="/opt/app/bin":.:$PATH`}, "FAIL"},
		{"+=", []string{"PATH+=:.:/opt/x/bin"}, "FAIL"},
		{"+= at the end", []string{"PATH+=:."}, "PASS"},
		{"a quoted assignment", []string{`export "PATH=.:$PATH"`}, "FAIL"},
		{"for one command", []string{"PATH=.:$PATH ls"}, "ERROR"},
		{"in a subshell", []string{"(PATH=.:$PATH)\nx=$(PATH=.:$PATH; ls)\nPATH=.:$PATH | cat"}, "ERROR"},
		{"printed", []string{"echo 'PATH=.:$PATH'; cat <<EOF\nPATH=.:$PATH\nEOF"}, "PASS"},
		{"another variable", []string{"MANPATH=.:$MANPATH; export INFOPATH=:$INFOPATH"}, "PASS"},
		// Later assignments.
		{"a later file adds after it", []string{"PATH=$PATH:.", "PATH=$PATH:/opt/app/bin"}, "FAIL"},
		{"a later file adds before it", []string{"PATH=$PATH:.", "PATH=/opt/app/bin:$PATH"}, "PASS"},
		{"a later file replaces it", []string{"PATH=.:$PATH", "PATH=/usr/bin:/bin"}, "ERROR"},
		{"what follows makes it another directory", []string{"PATH=$PATH:", "PATH=$PATH/opt/a:/opt/b"}, "PASS"},
		{"read-only before it", []string{"readonly PATH", "PATH=.:$PATH"}, "ERROR"},
		{"read-only after it", []string{"readonly PATH=.:$PATH", "PATH=/usr/bin"}, "FAIL"},
		{"added again by a function", []string{munge + "pathmunge . after", "pathmunge . after"}, "PASS"},
		// Variables.
		{"a variable that holds it", []string{"MYBIN=.\nexport PATH=$MYBIN:$PATH"}, "FAIL"},
		{"a variable of another file", []string{"MYBIN=.", "export PATH=${MYBIN}:$PATH"}, "FAIL"},
		{"a variable that is a directory", []string{"JAVA_HOME=/usr/lib/jvm/java\nexport PATH=$JAVA_HOME:$PATH"}, "PASS"},
		{"a variable that is not set", []string{"export PATH=$EXTRA:$PATH"}, "FAIL (conditional)"},
		{"a variable that is not set, last", []string{"export PATH=$PATH:$EXTRA"}, "PASS"},
		{"a part that is not set", []string{"export PATH=$PATH:$JAVA_HOME/bin:$M2_HOME/bin"}, "PASS"},
		{"a relative part", []string{"D=.\nexport PATH=$D/bin:$PATH"}, "FAIL"},
		{"only when it is set", []string{`PATH="${EXTRA:+$EXTRA:}$PATH${MORE:+:$MORE}"`}, "PASS"},
		{"a default", []string{`PATH="${EXTRA:-/opt/a}:$PATH"`}, "PASS"},
		{"a default that is it", []string{`: ${EXTRA:=.}` + "\n" + `PATH="$EXTRA:$PATH"`}, "FAIL (conditional)"},
		{"tested first", []string{`[ -n "$EXTRA" ] && PATH=$EXTRA:$PATH` + "\n" + `if [ -d "$MORE" ]; then PATH=$MORE:$PATH; fi`}, "PASS"},
		{"tested without quotes", []string{`[ -d $EXTRA ] && PATH=$EXTRA:$PATH`}, "FAIL (conditional)"},
		{"set in some sessions", []string{"[ -r /opt/x ] && EXTRA=/opt/x/bin\nPATH=$EXTRA:$PATH"}, "FAIL (conditional)"},
		{"tested with -v", []string{`[[ -v EXTRA ]] && PATH=$EXTRA:$PATH`}, "PASS"},
		{"set in some sessions, and compared", []string{"[ -r /opt/x ] && EXTRA=/opt/x/bin\n" + `[ "$EXTRA" != "" ] && PATH=$EXTRA:$PATH; if [ "x$EXTRA" != x ]; then PATH=$EXTRA:$PATH; fi`}, "PASS"},
		{"set in some sessions, and tested in parentheses", []string{"[ -r /opt/x ] && EXTRA=/opt/x/bin\n" + `[[ ( -n $EXTRA || -z $PATH ) && -d $EXTRA ]] && PATH=$EXTRA:$PATH`}, "PASS"},
		{"set in some sessions, and tested", []string{"[ -r /opt/x ] && EXTRA=/opt/x/bin\n" + `[ "$EXTRA" ] && PATH=$EXTRA:$PATH`}, "PASS"},
		{"unset", []string{"EXTRA=/opt/a\nunset EXTRA\nPATH=$EXTRA:$PATH"}, "FAIL"},
		// Functions and loops.
		{"pathmunge", []string{munge, "pathmunge ."}, "FAIL"},
		{"pathmunge after", []string{munge, "pathmunge . after"}, "PASS"},
		{"pathmunge after, twice", []string{munge, "pathmunge . after; pathmunge /opt/a after"}, "FAIL (conditional)"},
		{"a function that is removed", []string{munge + "unset -f pathmunge", "pathmunge ."}, "PASS"},
		{"a function that is not called", []string{"f() { PATH=.:$PATH; }"}, "ERROR"},
		{"a local PATH", []string{"f() { local PATH=.:$PATH; ls; }\nf"}, "ERROR"},
		{"a local read-only PATH", []string{"f() { local -r PATH=/usr/bin; ls; }\nf\nPATH=.:$PATH"}, "FAIL"},
		{"a function over its arguments", []string{`add() { for d in "$@"; do PATH=$PATH:$d; done; }` + "\nadd /opt/a . /opt/b"}, "FAIL"},
		{"a function with shift", []string{"add() { while [ $# -gt 0 ]; do PATH=$PATH:$1; shift; done; }\nadd /opt/a /opt/b /opt/c /opt/d ."}, "PASS"},
		{"a function with shift, and more after it", []string{"add() { while [ $# -gt 0 ]; do PATH=$PATH:$1; shift; done; }\nadd /opt/a /opt/b /opt/c . /opt/d"}, "FAIL"},
		{"a function that tells", []string{`has() { case ":$PATH:" in *":$1:"*) return 0;; esac; return 1; }` + "\nhas . || PATH=$PATH:.\nhas . || PATH=.:$PATH"}, "ERROR"},
		{"a loop over directories", []string{"for d in /opt/a . /opt/b; do\n  PATH=$PATH:$d\ndone"}, "FAIL"},
		{"set in some sessions, and added with a separator", []string{"[ -r /opt/x ] && EXTRA=/opt/x\nPATH=${EXTRA:+$EXTRA:}$PATH"}, "PASS"},
		{"pathprepend of LFS", []string{lfs + "pathprepend /opt/a"}, "ERROR"},
		{"pathprepend of LFS, with it", []string{lfs + "pathprepend ."}, "ERROR"},
		{"pathappend of LFS, with more after it", []string{lfs + "pathappend .\nPATH=$PATH:/opt/b"}, "ERROR"},
		{"a list that is not known, and it", []string{"for d in $(app dirs); do NEW=.; done\nPATH=$NEW:$PATH"}, "FAIL (conditional)"},
		{"what is cut at a text", []string{"X=/opt/a.:/b\nPATH=${X%%:*}:$PATH"}, "ERROR"},
		{"a pattern with a set", []string{"D=.; X=/opt/a\ncase $X in *[!/]/) PATH=$D:$PATH;; /[a-z]*) ;; *) PATH=$D:$PATH;; esac"}, "PASS"},
		{"for another system", []string{"X=no\n" + `if [ -n "${BASH_VERSION:-}" ] || [ -n "${ZSH_VERSION:-}" ]; then case $OSTYPE in darwin*) X=yes;; esac; else X=$(uname); fi; [ "$X" = yes ] && PATH=${PATH//a:/}`}, "ERROR"}, // it does not run, but has a ":" as it is written
		{"a version of bash", []string{`[ "$BASH_VERSION" = 5 ] && PATH=.:$PATH`}, "FAIL (conditional)"},
		{"a loop over what set makes the arguments", []string{"set /opt/a . /opt/b\nfor d; do PATH=$PATH:$d; done"}, "FAIL"},
		{"options of set", []string{"set -o noglob -f\nfor d; do PATH=$PATH:$d; done\nset -f -- .\nPATH=$PATH:$1"}, "PASS"},
		{"a loop over a pattern", []string{"for d in /opt/*; do PATH=$PATH:$d; done", `[[ ":$PATH:" == *:/opt/a:* ]] && PATH=.:$PATH`}, "FAIL (conditional)"},
		{"a loop that tests them", []string{"for d in /opt/*/bin /srv/bin; do [ -d \"$d\" ] && PATH=\"$PATH:$d\"; done"}, "PASS"},
		// Lines.
		{"continued lines", []string{"export PATH=/usr/local/bin:\\\n.:\\\n/usr/bin:/bin"}, "FAIL"},
		{"continued lines, without it", []string{"export PATH=$PATH:\\\n/opt/a/bin", "PATH=$PATH:/opt/b"}, "PASS"},
		{"a blank that is escaped", []string{"D=/opt/a\\ \nPATH=.:$PATH"}, "FAIL"},
		// Any user.
		{"for users", []string{"case $HOME in /home/*) PATH=.:$PATH;; esac"}, "FAIL (conditional)"},
		{"but not for root", []string{`[ "$HOME" != /root ] && PATH=.:$PATH`}, "FAIL (conditional)"},
		{"for a shell", []string{`[ "$SHELL" = /bin/zsh ] && PATH=.:$PATH`}, "FAIL (conditional)"},
		{"a home directory that is not known", []string{"PATH=$HOME/bin:$HOME:~/.local/bin:$PATH", "[ -f \"$HOME/.x\" ] && . \"$HOME/.x\"; . ~/.y"}, "PASS"},
		// Conditions.
		{"in some sessions", []string{"if [ -r /opt/x ]; then PATH=.:$PATH; fi"}, "FAIL (conditional)"},
		{"in both branches", []string{"if [ -r /opt/x ]; then PATH=.:$PATH; else PATH=:$PATH; fi"}, "FAIL (conditional)"},
		{"not in an interactive shell", []string{"case $- in *i*) ;; *) PATH=.:$PATH;; esac\n[ \"$PS1\" ] || PATH=.:$PATH"}, "ERROR"},
		{"unless it is there", []string{`[[ ":$PATH:" == *:.:* ]] || PATH=.:$PATH`}, "FAIL"},
		{"after a return", []string{"return\nPATH=.:$PATH"}, "ERROR"},
		{"a return of some sessions", []string{"[ $UID = 0 ] || return\nPATH=.:$PATH"}, "FAIL"}, // of all sessions of root
		{"a case that goes on", []string{"X=a\ncase $X in a) D=. ;;& a*) PATH=$D:$PATH ;; esac"}, "FAIL"},
		{"for the program that replaces the shell", []string{"PATH=.:$PATH exec bash"}, "FAIL"},
		{"for a program that has only redirections", []string{"PATH=.:$PATH exec 3>&1"}, "ERROR"},
		// What is not followed.
		{"env of the program that replaces the shell", []string{"exec env PATH=.:$PATH bash"}, "ERROR"},
		{"the output of a command", []string{"PATH=$(getconf PATH):/opt/a"}, "ERROR"},
		{"a directory a command prints", []string{"PATH=$PATH:$(go env GOPATH)/bin"}, "PASS"},
		{"replaced after that", []string{"PATH=$(getconf PATH)", "PATH=/usr/bin:/bin"}, "PASS"},
		{"a variable that other code may set", []string{`eval "$(app env)"` + "\nPATH=$EXTRA:$PATH"}, "ERROR"},
		{"a file that is not followed", []string{`. "$(app env)"` + "\nPATH=$EXTRA:$PATH"}, "ERROR"},
		{"a part that other code may set", []string{`eval "$(app env)"` + "\nPATH=$APP_HOME/bin:$PATH"}, "PASS"},
		{"what the stock files evaluate", []string{`eval "$(dircolors -b)"` + "\nPATH=$EXTRA:$PATH"}, "FAIL (conditional)"},
		{"eval of an assignment", []string{`eval "PATH=.:$PATH"`}, "ERROR"},
		{"eval that prints one", []string{`eval "$(echo 'export PATH=.:$PATH')"`}, "ERROR"},
		{"read", []string{"read -r PATH < /etc/path"}, "ERROR"},
		{"a loop over a file", []string{"while read -r d; do PATH=$PATH:$d; done < /etc/paths"}, "ERROR"},
		{"exported from a file", []string{"export $(cat /etc/app.env | xargs)\nPATH=$EXTRA:$PATH"}, "ERROR"},
		{"exported from a file, by itself", []string{"export $(cat /etc/app.env | xargs)"}, "PASS"},
		{"exported from what prints PATH", []string{"export $(echo PATH=.:/bin)"}, "ERROR"},
		{"exported lines", []string{`while read -r l; do export "$l"; done < /etc/app.env` + "\nPATH=$EXTRA:$PATH"}, "ERROR"},
		{"a separator a command prints", []string{"D=$(echo .:)\nPATH=$D$PATH"}, "ERROR"},
		{"a separator before PATH as it is written", []string{"PATH=/usr/bin:/bin\nPATH=$(echo .:)$PATH"}, "ERROR"},
		{"a separator after PATH as it is written", []string{"PATH=/usr/bin:/bin\nPATH=${PATH}$(echo :.:/x)"}, "ERROR"},
		{"names that are not known", []string{`printf -v "$(app)" %s .:/bin`}, "ERROR"},
		{"a name for read", []string{"V=PATH\nread -r $V < /etc/path"}, "ERROR"},
		{"a name for unset", []string{"V=PATH\nunset $V\nPATH=$PATH:/bin"}, "FAIL"},
		{"another name for PATH", []string{"declare -n p=PATH\np=.:$p"}, "ERROR"},
		{"an alias that sets it", []string{"alias dot='export PATH=.:$PATH'\ndot"}, "ERROR"},
		{"an alias for one command", []string{"alias x='PATH=/opt/x:$PATH x'; alias path='echo $PATH'"}, "PASS"},
		{"an alias with more after it", []string{"alias x='export PATH=.:$PATH FOO=1'", "alias y='PATH=\"$PATH:/a b:.:/c\"'"}, "ERROR"},
		{"a trap of two lines", []string{"trap 'PATH=.:$PATH\nexport PATH' DEBUG"}, "ERROR"},
		{"a name in a variable, added to", []string{"V=PATH\nexport $V+=:.:/x"}, "ERROR"},
		{"assignments in a variable", []string{"V='A=1 PATH=.:/bin'\nexport $V"}, "ERROR"},
		{"names that start alike", []string{`unset arr[$(x)] my_$(x)`}, "PASS"},
		{"names that may be PATH", []string{`unset ${!PA@}`}, "ERROR"},
		{"words of PATH", []string{"IFS=:\nset -- $PATH\nunset IFS\nPATH=$1:/x:$2:$PATH"}, "ERROR"},
		{"an argument that some sessions have", []string{munge, "D=.\npathmunge $EXTRA after\nf() { PATH=$PATH:$2:/x; }\nf $EXTRA /opt/a $D"}, "FAIL (conditional)"},
		{"arguments that are not known", []string{"f() { [ $# -gt 1 ] && PATH=.:$PATH; }\nf $(app dirs)"}, "FAIL (conditional)"},
		{"a home directory in a pattern", []string{"case $HOME/abc in ~/[a-z]*) PATH=.:$PATH;; esac"}, "FAIL (conditional)"},
		{"a trap that sets it", []string{"trap 'PATH=.:$PATH' DEBUG"}, "ERROR"},
		{"read-only variables", []string{"readonly D=.\nunset D\nPATH=${D:-/opt/a}:$PATH"}, "FAIL"},
		{"a read-only local variable", []string{"f() { local -r D=.; }\nf\nD=/opt/a\nPATH=$D:$PATH"}, "PASS"},
		{"cut to size", []string{"PATH=${PATH//:.:/:}"}, "ERROR"},
		{"a name in a variable", []string{"V=PATH\nexport $V=$(app path):.:/x"}, "ERROR"},
		{"a file with a syntax error", []string{"fi\nPATH=/opt/a:$PATH"}, "ERROR"},
		{"a function that calls itself", []string{"f() { PATH=$PATH:$1; [ -r $1 ] && f $1; }\nf /opt/a"}, "ERROR"},
		{"a text that grows", []string{"PATH=" + strings.Repeat("$A", 40) + "\n"}, "PASS"},
		// Files of others.
		{"cargo", []string{"case \":${PATH}:\" in\n    *:\"$HOME/.cargo/bin\":*)\n        ;;\n    *)\n        export PATH=\"$HOME/.cargo/bin:$PATH\"\n        ;;\nesac"}, "PASS"},
		{"nvm", []string{"export NVM_DIR=\"$HOME/.nvm\"\n[ -s \"$NVM_DIR/nvm.sh\" ] && \\. \"$NVM_DIR/nvm.sh\""}, "PASS"},
		{"snapd", []string{"snap_bin_path=\"/snap/bin\"\nif [ -n \"${PATH##*${snap_bin_path}}\" ] && [ -n \"${PATH##*${snap_bin_path}:*}\" ]; then\n    export PATH=\"$PATH:${snap_bin_path}\"\nfi"}, "PASS"},
		{"conda", []string{"export CONDA_EXE='/opt/conda/bin/conda'\nif [ -z \"${CONDA_SHLVL+x}\" ]; then\n    \\export CONDA_SHLVL=0\n    PATH=\"$(\\dirname \"$(\\dirname \"$CONDA_EXE\")\")/condabin${PATH:+\":${PATH}\"}\"\n    \\export PATH\nfi"}, "PASS"},
		{"the functions of bash-completion", []string{"f()\n{\n    x=${option%%[<{().[]*}\n    local PATH=$PATH:/sbin\n}\n"}, "PASS"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, env := profileFacts(t, tt.files...)
			if got := pathVerdict(f); got != tt.want {
				t.Errorf("%s, want %s: %+v %v", got, tt.want, env.PathCurrentDir, f.Skipped)
			}
		})
	}
}

// The assignment that adds the entry is named, and the one that adds what follows it.
func TestShellEnvPathSources(t *testing.T) {
	t.Parallel()
	m := fixtureFS(t, "rocky-9").
		AddFile("/etc/profile.d/dot.sh", "export PATH=$PATH:.\n", 0o644, 0, 0).
		AddFile("/root/.bash_profile", "# User specific environment and startup programs\nPATH=$PATH:$HOME/bin\nexport PATH\n", 0o644, 0, 0)
	env := shellEnv(t, m)
	want := ShellPathEntry{Entry: ".", Value: "$PATH:.", Source: "/etc/profile.d/dot.sh:1", FollowedBy: "/root/.bash_profile:2"}
	if len(env.PathCurrentDir) != 1 || env.PathCurrentDir[0] != want {
		t.Errorf("%+v, want %+v", env.PathCurrentDir, want)
	}
	m = fixtureFS(t, "rocky-9").AddFile("/etc/profile.d/zz.sh", "pathmunge .\n", 0o644, 0, 0)
	want = ShellPathEntry{Entry: ".", Value: "$1:$PATH", Source: "/etc/profile.d/zz.sh:1"}
	if env := shellEnv(t, m); len(env.PathCurrentDir) != 1 || env.PathCurrentDir[0] != want {
		t.Errorf("a function: %+v, want the line that calls it", env.PathCurrentDir)
	}
}

// Files that set PATH before the shell starts: their values are taken as they are written.
func TestShellEnvPathBeforeTheShell(t *testing.T) {
	t.Parallel()
	const reset = "if [ \"$(id -u)\" -eq 0 ]; then\n  PATH=/usr/sbin:/usr/bin\nelse\n  PATH=/usr/bin\nfi\nexport PATH\n"
	for _, tt := range []struct{ name, environment, loginDefs, profile, want string }{
		{"a variable of environment", "EXTRA=/opt/a\n", "", "PATH=$EXTRA:$PATH\n", "PASS"},
		{"environment", "PATH=\".:/usr/bin\"\n", "", "", "FAIL"},
		{"environment, replaced in a login shell", "PATH=.:/usr/bin\n", "", reset, "FAIL"},
		{"environment, last", "PATH=/usr/bin:.\n", "", "", "PASS"},
		{"environment, last until the profile", "PATH=/usr/bin:.\n", "", "PATH=$PATH:/opt/a\n", "FAIL"},
		{"environment, last and replaced", "PATH=/usr/bin:.\n", "", reset, "PASS"},
		{"environment, sourced", "A=1\nEXTRA=.\n", "", ". /etc/environment\nPATH=$EXTRA:$PATH\n", "FAIL"},
		{"environment, sourced as a shell reads it", "A=1\nPATH=/bin:$HOME/bin\n", "", "PATH=.\n. /etc/environment\nPATH=$PATH:/opt/a\n", "PASS"},
		{"environment without lines, sourced", "", "", ". /etc/environment\n", "PASS"},
		{"environment expands nothing", "PATH=$PATH:/opt/a\n", "", "", "FAIL"},
		{"environment has what is added", "PATH=/usr/sbin:/usr/bin:.\n", "", munge + "pathmunge /usr/sbin after\n", "PASS"},
		{"login.defs", "", "ENV_SUPATH\tPATH=.:/usr/bin\n", reset, "FAIL"},
		{"login.defs, without the name", "", "ENV_PATH /usr/bin::/bin\n", reset, "FAIL"},
		{"login.defs, last until the profile", "", "ENV_SUPATH PATH=/usr/bin:.\n", "PATH=$PATH:/opt/a\n", "FAIL"},
		{"login.defs, last", "", "ENV_SUPATH PATH=/usr/bin:.\n", reset, "PASS"},
		{"login.defs of Debian", "", "ENV_SUPATH\tPATH=/usr/sbin:/usr/bin\nENV_PATH\tPATH=/usr/bin\n", reset, "PASS"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/environment", tt.environment, 0o644, 0, 0).
			AddFile("/etc/login.defs", tt.loginDefs, 0o644, 0, 0).AddFile("/etc/profile", tt.profile, 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil {
			t.Fatal(err)
		}
		if got := pathVerdict(f); got != tt.want {
			t.Errorf("%s: %s, want %s: %+v %v", tt.name, got, tt.want, f.Value.(*ShellEnv).PathCurrentDir, f.Skipped)
		}
	}
	m := hostfs.NewMemFS().AddFile("/etc/login.defs", "", 0o600, 0, 0).SetError("/etc/login.defs", fsErrPermission)
	if f, err := collect(t, shellEnvCollector{}, m); err != nil || pathVerdict(f) != "ERROR" {
		t.Errorf("a login.defs that cannot be read: %v, %v", err, f.Partial)
	}
}

// In the files of root, a test of the user is one of root.
func TestShellEnvPathOfRoot(t *testing.T) {
	t.Parallel()
	for file, want := range map[string]string{
		"D=.\n[ \"$(id -u)\" = 0 ] || PATH=$D:$PATH\n": "PASS",
		"D=.\n[ $UID -ge 1000 ] && PATH=$D:$PATH\n":    "PASS",
		"D=.\n[ $EUID -eq 0 ] && PATH=$D:$PATH\n":      "FAIL",
	} {
		m := hostfs.NewMemFS().AddFile("/root/.bashrc", file, 0o644, 0, 0).
			AddFile("/root/.profile", "if [ \"$BASH\" ]; then\n  if [ -f ~/.bashrc ]; then\n    . ~/.bashrc\n  fi\nfi\n", 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || pathVerdict(f) != want {
			t.Errorf("%q: %s, want %s; %v", file, pathVerdict(f), want, err)
		}
	}
}

// A shell that is started in a login shell reads .bashrc once more, with the variables that are exported.
func TestShellEnvPathOfInnerShells(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ profile, bashrc, bashProfile, want string }{
		{"", "PATH=.:$PATH\n", ". ~/.bashrc\nPATH=/usr/bin:/bin\n", "FAIL"},
		{"", "PATH=$PATH:.\n", ". ~/.bashrc\n", "PASS"},
		{"", "PATH=/opt/a:$PATH\n", "PATH=$PATH:.\n. ~/.bashrc\n", "PASS"},
		{"export EXTRA=/opt/a\n", "PATH=$EXTRA:$PATH\n", ". ~/.bashrc\n", "PASS"},
		{"EXTRA=/opt/a\nexport EXTRA\n", "PATH=$EXTRA:$PATH\n", ". ~/.bashrc\n", "PASS"},
		{"EXTRA=/opt/a\n", "PATH=$EXTRA:$PATH\n", ". ~/.bashrc\n", "FAIL (conditional)"},
		{"", "PATH=.:$PATH\n", "PATH=$PATH:/root/bin\n", "FAIL"}, // only a shell in the login shell reads .bashrc
		{"D=.\nexport D\n", "PATH=$D:$PATH\n", "", "FAIL"},
		{"readonly PATH\n", "PATH=.:$PATH\n", ". ~/.bashrc\n", "FAIL"},
		{"set -a\nEXTRA=/opt/a\nset +a\n", "PATH=$EXTRA:$PATH\n", ". ~/.bashrc\n", "PASS"},
		{"", "PATH=$PATH:/opt/a\n", ". ~/.bashrc\nPATH=/usr/bin:/bin:.\n", "FAIL"},
		{"", "PATH=$PATH:/opt/a\n", ". ~/.bashrc\nPATH=$PATH:.\n", "PASS"}, // PATH has /opt/a before the . too
		{"", "PATH=$PATH:/opt/a:.\n", ". ~/.bashrc\n", "PASS"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", tt.profile, 0o644, 0, 0).
			AddFile("/root/.bashrc", tt.bashrc, 0o644, 0, 0).AddFile("/root/.bash_profile", tt.bashProfile, 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || pathVerdict(f) != tt.want {
			t.Errorf("%+v: %s, %v", tt, pathVerdict(f), err)
		}
	}
	// The bashrc of RHEL reads /etc/profile.d in a shell that is not a login shell.
	m := fixtureFS(t, "rocky-9").AddFile("/etc/profile.d/dot.sh", "PATH=.:$PATH\n", 0o644, 0, 0).
		AddFile("/root/.bashrc", ". /etc/bashrc\n", 0o644, 0, 0).AddFile("/root/.bash_profile", ". ~/.bashrc\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/zz.sh", "shopt -q login_shell && PATH=/usr/bin:/bin\n", 0o644, 0, 0)
	if env := shellEnv(t, m); len(env.PathCurrentDir) != 1 || env.PathCurrentDir[0].Last || env.PathCurrentDir[0].Source != "/etc/profile.d/dot.sh:1" {
		t.Errorf("RHEL: %+v", env.PathCurrentDir)
	}
}

// The startup files of the distributions have nothing to report, and nothing that is not followed.
func TestShellEnvPathStock(t *testing.T) {
	t.Parallel()
	for _, distro := range []string{"debian-12", "debian-13", "rocky-8", "rocky-9", "centos-7", "ubuntu-26.04", "alpine-3.22"} {
		f, err := collect(t, shellEnvCollector{}, fixtureFS(t, distro))
		if err != nil || pathVerdict(f) != "PASS" {
			t.Errorf("%s: %s, %v, %v", distro, pathVerdict(f), err, f.Skipped)
		}
	}
}

// Values of variables, and commands, may hold secrets: the facts have neither.
func TestShellEnvPathHoldsNoValues(t *testing.T) {
	t.Parallel()
	f, env := profileFacts(t, "V=PATH\nexport $V=$(curl -u hunter2 x):.:/x\nTOKEN=hunter2\nPATH=$TOKEN:$(curl -H hunter2 x):$PATH\nPATH=${NONE:-$TOKEN}:$PATH\nf() { PATH=$1:$PATH; }\nf hunter2\nPATH=`echo hunter2`:$PATH\nPATH=${X:-$(curl -u hunter2 x)}:.:$PATH\nPATH=${X:-`curl hunter2`}:.:$PATH\n")
	if len(env.PathCurrentDir) != 5 || len(f.Skipped) == 0 {
		t.Fatalf("%+v %v", env.PathCurrentDir, f.Skipped)
	}
	for _, e := range env.PathCurrentDir {
		if e.Entry != "relative" && e.Entry != "." || strings.Contains(e.Value, "hunter2") {
			t.Errorf("%+v", e)
		}
	}
	for _, e := range env.Path {
		if strings.Contains(e.Value, "hunter2") {
			t.Errorf("%+v", e)
		}
	}
	if notes := strings.Join(f.Skipped, " "); strings.Contains(notes, "hunter2") {
		t.Error(notes)
	}
}

// A file made to take long is not followed to its end.
func TestShellEnvPathIsBounded(t *testing.T) {
	// Not parallel: it measures time.
	for name, profile := range map[string]func(n int) string{
		"defaults in defaults": func(n int) string {
			return "PATH=" + strings.Repeat("${a:-", n) + strings.Repeat("}", n) + ":$PATH\n"
		},
		"empty entries": func(n int) string { return "PATH=" + strings.Repeat(":", 2*n) + "\n" },
		"entries":       func(n int) string { return "PATH=" + strings.Repeat(".:a:", n/2-100) + "\nPATH=$PATH:/x\n" },
		"patterns": func(n int) string { // an ERROR only for its limit
			return "x=a; case $x in\n" + strings.Repeat("[b]"+strings.Repeat("?", 200)+") ;;\n", n/8) + "esac\n"
		},
		"values in values": func(n int) string { return strings.Repeat("PATH=/", n) + "\n" },
		"negations":        func(n int) string { return "[ " + strings.Repeat("! ", 5*n) + "-n $x ] && PATH=$x:$PATH; PATH=$(x)\n" },
		"parentheses": func(n int) string {
			return "[[ " + strings.Repeat("( ", 3*n) + "-n $x" + strings.Repeat(" )", 3*n) + " ]] || PATH=$(x)\n"
		},
	} {
		t.Run(name, func(t *testing.T) {
			checkGrowth(t, 4000, func(n int) {
				if f, _ := profileFacts(t, profile(n)); n == 16_000 && pathVerdict(f) == "PASS" {
					t.Error("it passes")
				}
			})
		})
	}
}

// Files that make a stack or the memory overflow are read up to a limit. A
// stack that overflows ends the process: nothing recovers from it.
func TestShellEnvPathLimits(t *testing.T) {
	t.Parallel()
	const n = 600_000
	for name, files := range map[string][]string{
		"blocks, and the file again": {strings.Repeat("{\n", n) + ". /etc/profile\n" + strings.Repeat("}\n", n)},
		"blocks on a line":           {strings.Repeat("{ ", n/2) + ". /etc/profile;" + strings.Repeat(" }", n/2) + "\n"},
		"blocks that call":           {"f() {\n" + strings.Repeat("{ ", 900) + "f;" + strings.Repeat(" }", 900) + "\n}\nf\n"},
		"subshells":                  {strings.Repeat("( ", n/20) + "\n"},
		"expansions":                 {"x=" + strings.Repeat("${a:-", n/5) + "\n"},
		"commands in quotes":         {"x=" + strings.Repeat(`"$(`, n/5) + "\n"},
		"lines":                      {strings.Repeat("a\n", n), strings.Repeat("a\n", n)},
		"words":                      {strings.Repeat("a ", maxShellNodes/2) + "\n" + strings.Repeat("a ", maxShellNodes/2) + "\n"},
	} {
		m := hostfs.NewMemFS()
		for k, content := range files {
			m.AddFile([]string{"/etc/profile", "/root/.profile"}[k], content, 0o644, 0, 0)
		}
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || name != "blocks that call" && pathVerdict(f) != "ERROR" {
			t.Errorf("%s: %s, %v", name, pathVerdict(f), err)
		}
	}
}

// A file that runs itself leaves the variables that it sets, and is not the same file twice when they differ.
func TestShellEnvPathOfFileThatRunsItself(t *testing.T) {
	t.Parallel()
	const self = ". /etc/profile.d/x.sh\n"
	for _, file := range []string{
		"[ -e /run/x ] || {\n  touch /run/x\n  " + self + "}\nPATH=$D:/usr/bin\nD=.\n",
		"if [ \"$X\" = 1 ]; then\n  D=.\n  PATH=$D:$PATH\n  exec /bin/zsh\nfi\n[ -e /x ] && " + self + "X=1\n" + self + "PATH=/usr/bin:/bin\n",
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", "D=/opt\nX=0\n"+self, 0o644, 0, 0).AddFile("/etc/profile.d/x.sh", file, 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || !strings.HasPrefix(pathVerdict(f), "FAIL") {
			t.Errorf("%q: %s, %v", file, pathVerdict(f), err)
		}
	}
}

// A file is read when following the variables tells its name.
func TestShellEnvPathOfSourcedFiles(t *testing.T) {
	t.Parallel()
	const dot = "PATH=.:$PATH\n"
	for _, tt := range []struct{ name, profile, want string }{
		{"escaped", `\. /opt/my/b.sh`, "FAIL"},
		{"builtin", `builtin . /opt/my/b.sh`, "FAIL"},
		{"a directory in a variable", "DIR=/opt/my\n. $DIR/b.sh", "FAIL"},
		{"an argument", `load() { [ -r "$1" ] && . "$1"; }` + "\nload /opt/my/b.sh", "FAIL"},
		{"names of a list", "for m in a b; do . /opt/my/$m.sh; done", "FAIL"},
		{"names of a pattern", `for f in /opt/my/*.sh; do . "$f"; done`, "FAIL"},
		{"a pattern", ". /opt/my/b*", "FAIL"},
		{"a pattern after quotes", "DIR=/opt/my\n. \"$DIR\"/b*.sh", "FAIL"},
		{"a pattern with a negated set", "DIR=/opt/my\nfor f in $DIR/[!a]*.sh; do . \"$f\"; done", "FAIL"},
		{"a pattern with a class", "for f in /opt/my/[[:alpha:]]*.sh; do . \"$f\"; done", "ERROR"},
		{"a pattern after braces", "DIR=/opt/my\nfor f in ${DIR}/a*.sh; do . \"$f\"; done", "PASS"},
		{"a file with arguments", "DIR=/opt/my\n. $DIR/d.sh /opt/x", "PASS"},
		{"a file with it as an argument", "DIR=/opt/my\nset /opt/x\n. $DIR/d.sh .\nPATH=$PATH:$1", "FAIL"},
		{"a file of another user", ". ~bob/env.sh", "ERROR"},
		{"a pattern without files", `for f in /opt/none/*.sh; do . "$f"; done`, "PASS"},
		{"a file that is not there", "DIR=/opt/my\n. $DIR/none.sh", "PASS"},
		{"a file that sets nothing", "DIR=/opt/my\n. $DIR/a.sh", "PASS"},
		{"a file that sources another", "DIR=/opt/my\n. $DIR/c.sh", "FAIL"},
		{"a name a command prints", ". \"$(app)/env.sh\"", "ERROR"},
		{"a name a command prints, and it", "PATH=.:$PATH\n. \"$(app)/env.sh\"", "FAIL (conditional)"},
		{"a relative name", ". env.sh", "ERROR"},
		{"what a command prints", "source <(app completion bash)", "PASS"},
		{"what it prints sets PATH", `source /dev/stdin <<< "PATH=.:/bin"`, "ERROR"},
		{"a directory", "DIR=/opt\n. $DIR/my", "ERROR"},
		{"a file that is not read", "DIR=/etc\n. $DIR/shadow", "ERROR"},
		{"a file outside of the root", "DIR=/opt/my\n. $DIR/../../../../etc/none", "PASS"},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", tt.profile+"\n", 0o644, 0, 0).AddDir("/opt/my", 0o755, 0, 0).
			AddFile("/opt/my/a.sh", "X=1\n", 0o644, 0, 0).AddFile("/opt/my/b.sh", dot, 0o644, 0, 0).
			AddFile("/opt/my/d.sh", "PATH=$1:$PATH\n", 0o644, 0, 0).AddFile("/opt/my/c.sh", ". $DIR/b.sh\n", 0o644, 0, 0).AddFile("/etc/shadow", "root:$6$hunter2:1::::::\n", 0o600, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || pathVerdict(f) != tt.want {
			t.Errorf("%s: %s, want %s: %+v %v %v", tt.name, pathVerdict(f), tt.want, f.Value.(*ShellEnv).PathCurrentDir, f.Skipped, err)
		}
		if notes := strings.Join(f.Skipped, " "); strings.Contains(notes, "hunter2") {
			t.Errorf("%s: %s", tt.name, notes)
		}
	}
	// The stock .bashrc of RHEL 9.
	m := hostfs.NewMemFS().AddFile("/root/.bash_profile", ". ~/.bashrc\n", 0o644, 0, 0).
		AddFile("/root/.bashrc", "if [ -d ~/.bashrc.d ]; then\n  for rc in ~/.bashrc.d/*; do\n    if [ -f \"$rc\" ]; then\n      . \"$rc\"\n    fi\n  done\nfi\nunset rc\n", 0o644, 0, 0)
	if f, err := collect(t, shellEnvCollector{}, m); err != nil || pathVerdict(f) != "PASS" {
		t.Errorf("no .bashrc.d: %s, %v, %v", pathVerdict(f), f.Skipped, err)
	}
	m.AddDir("/root/.bashrc.d", 0o755, 0, 0).AddFile("/root/.bashrc.d/dot", dot, 0o644, 0, 0)
	if env := shellEnv(t, m); len(env.PathCurrentDir) != 1 || env.PathCurrentDir[0].Last || env.PathCurrentDir[0].Source != "/root/.bashrc.d/dot:1" {
		t.Errorf(".bashrc.d: %+v", env.PathCurrentDir)
	}
	// A umask in it is one of the list; whether a TMOUT comes before or after another one is not known.
	m.AddFile("/root/.bashrc.d/dot", "umask 027\n", 0o644, 0, 0)
	if f, err := collect(t, shellEnvCollector{}, m); err != nil || len(f.Partial) > 0 || len(f.Value.(*ShellEnv).Umask) != 1 || f.Value.(*ShellEnv).Umask[0] != (ShellValue{Value: "027", Conditional: true, Source: "/root/.bashrc.d/dot:1", mask: "027"}) {
		t.Errorf("umask in .bashrc.d: %+v, %v, %v", f.Value.(*ShellEnv).Umask, f.Partial, err)
	}
}

// The name of a file may hold the value of a variable: it is called what the line that sources it has.
func TestShellEnvPathHoldsNoNames(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile", "TOKEN=hunter2\n. /opt/$TOKEN/a.sh\nf() { . \"$1\"; }\nf /opt/$TOKEN/b.sh\n. /opt/$TOKEN/dir\nfor f in /opt/$TOKEN/c*; do . $f; done\n", 0o644, 0, 0).
		AddDir("/opt/hunter2/dir", 0o755, 0, 0).AddFile("/opt/hunter2/a.sh", "PATH=.:$PATH\numask 0\nTMOUT=1\n", 0o644, 0, 0).
		AddFile("/opt/hunter2/b.sh", "PATH=./:$PATH\nfi\n", 0o644, 0, 0).AddFile("/opt/hunter2/c.sh", "PATH=:$PATH\n", 0o644, 0, 0)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := json.Marshal(f)
	if err != nil || strings.Contains(string(facts), "hunter2") {
		t.Errorf("%s, %v", facts, err)
	}
	if list := f.Value.(*ShellEnv).PathCurrentDir; len(list) != 3 || list[1].Source != "/etc/profile:2: /opt/$TOKEN/a.sh:1" {
		t.Errorf("%+v", list)
	}
	// What such a file does to TMOUT is not in order with the rest; umask commands are listed in any order.
	if umask := f.Value.(*ShellEnv).Umask; !slices.Contains(f.Partial, "tmout") || slices.Contains(f.Partial, "umask") || len(umask) != 1 || umask[0].Value != "0" || !umask[0].Conditional {
		t.Errorf("partial %v, umask %+v", f.Partial, umask)
	}
	if !slices.Contains(f.Unknown, "effective") || !slices.Contains(f.Unknown, "system_effective") {
		t.Errorf("unknown %v", f.Unknown)
	}
}
