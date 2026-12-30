package collect

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// statementsOf is what a file of alice has, as "umask wrong 2" or "path unread 0".
func statementsOf(t *testing.T, name, text string) string {
	t.Helper()
	var u *userScript
	if strings.HasPrefix(name, ".cshrc") {
		u = readCshScript("/home/alice/"+name, "/home/alice", nil, []byte(text))
	} else {
		u = readUserScript(context.Background(), hostfs.NewMemFS(), "/home/alice/"+name, "/home/alice", startupShell(name), nil, []byte(text))
	}
	var out []string
	for _, s := range u.statements {
		out = append(out, s.what+" "+map[certainty]string{wrong: "wrong", unread: "unread"}[s.certainty])
	}
	return strings.Join(out, ", ")
}

func TestUserPathStatements(t *testing.T) {
	t.Parallel()
	const wrongPath, unreadPath = "path wrong", "path unread"
	for text, want := range map[string]string{
		`PATH="$HOME/.local/bin:$HOME/bin:$PATH"`: "",
		"if ! [[ \"$PATH\" =~ \"$HOME/.local/bin:$HOME/bin:\" ]]\nthen\n    PATH=\"$HOME/.local/bin:$HOME/bin:$PATH\"\nfi\nexport PATH": "",
		`export PATH=$PATH:~/bin`:                          "",
		`export PATH=~/bin:$PATH`:                          "",
		`PATH="~/bin:$PATH"`:                               "",
		`PATH=${PATH}:${HOME}/go/bin`:                      "",
		`PATH="$HOME/bin${PATH:+:${PATH}}"`:                "",
		`PATH=$PATH:/home/alice/bin`:                       "",
		`PATH=$PATH:/home/alice/bin/../tools`:              "",
		`PATH+=:$HOME/bin`:                                 "",
		`declare -x PATH="$HOME/bin:$PATH"`:                "",
		`# PATH=$PATH:/opt/x`:                              "",
		`MANPATH=/opt/man LD_LIBRARY_PATH=/opt/lib`:        "",
		`echo "PATH=/opt/x"`:                               "",
		"cat <<EOF\nPATH=/opt/x\nEOF":                      "",
		`alias s='sudo env PATH=$PATH'`:                    "",
		`[ -d ~/bin ] && PATH="$HOME/bin:$PATH"`:           "",
		`PATH=$PATH:/opt/tools/bin`:                        wrongPath,
		`PATH="$PATH":/opt/tools/bin`:                      wrongPath,
		`PATH=$PATH:/usr/local/bin`:                        wrongPath,
		`export PATH=/usr/bin:/bin`:                        wrongPath,
		`PATH=$PATH:`:                                      wrongPath,
		`PATH=:$PATH`:                                      wrongPath,
		`PATH=`:                                            wrongPath,
		`PATH=$PATH:.`:                                     wrongPath,
		`PATH=$PATH:bin`:                                   wrongPath,
		`PATH=$PATH:$HOME/../bob/bin`:                      wrongPath,
		`PATH=$PATH:/home/alice/../bob/bin`:                wrongPath,
		`PATH=$PATH:/home/alicexx/bin`:                     wrongPath,
		`PATH=$PATH:${HOME}x/bin`:                          wrongPath,
		`PATH='$HOME/bin'`:                                 wrongPath, // no expansion in single quotes
		`PATH+=:/opt/x`:                                    wrongPath,
		`PATH=$PATH:/opt/$VERSION/bin`:                     wrongPath,
		`PATH=/opt/x:$PATH make`:                           wrongPath,
		`env PATH=/opt/x:$PATH make`:                       wrongPath,
		`if true; then export FOO=1 PATH=/opt/x:$PATH; fi`: wrongPath,
		"PATH=$HOME/bin:\\\n/opt/x:$PATH":                  wrongPath,
		"f() {\n  PATH=/opt/x:$PATH\n}":                    wrongPath,
		`PATH="${PATH:+$PATH:}/opt/x"`:                     wrongPath,
		`command export PATH=/opt/x:$PATH`:                 wrongPath,
		`PATH=$PATH:$JAVA_HOME/bin`:                        unreadPath,
		`PATH=$PATH:/home/$USER/bin`:                       unreadPath,
		`PATH=$HOME/$X:$PATH`:                              unreadPath,
		`PATH=$(getconf PATH)`:                             unreadPath,
		"PATH=`getconf PATH`":                              unreadPath,
		`PATH=${PATH//x/y}`:                                unreadPath,
		`PATH+=/x`:                                         unreadPath,
		`PATH=$PATH:~bob/bin`:                              unreadPath,
		`eval 'PATH=/opt/x:$PATH'`:                         unreadPath,
		`alias s='PATH=/opt/x:$PATH make'`:                 unreadPath,
		`PATH=(/opt/x)`:                                    unreadPath,
		"PATH=$HOME/bin:$PATH\nif true; then\nPATH=/opt/x": wrongPath + ", " + unreadPath,
		"PATH=$HOME/bin:$PATH\nx='":                        unreadPath,
		"PATH=$PATH:\x01\x02":                              unreadPath,
		"PATH='\x01'":                                      unreadPath,
		"for PATH in /opt/x; do :; done":                   unreadPath, "printf -v PATH %s /opt/x": unreadPath, "read -r PATH < x": unreadPath, "read -r x < $PATH": "", "for p in $PATH; do :; done": "",
		"PATH=$PATH:/opt/x\r\n":                                 wrongPath,
		"PATH=$PATH:$HOME/bin:$X:/opt/x":                        wrongPath,
		"path=(/opt/x $path)":                                   "", // a variable like any other in bash
		"[ -f ~/.bash_env ] && . ~/.bash_env\nPATH=~/bin:$PATH": "",
	} {
		if got := statementsOf(t, ".bashrc", text+"\n"); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	for text, want := range map[string]string{
		"path=(~/bin $path)": "", "path+=(~/bin)": "", "path=(${HOME}/bin $path)": "", `path=("$HOME/bin" "$path[@]")`: "", "path=(/opt/x $path)": wrongPath, "path+=/opt/x": wrongPath,
		"path=($^extra/bin(N) $path)": unreadPath, "path=(. $path)": wrongPath, "path=($X $path)": unreadPath, "path[1,0]=/opt/x": unreadPath, "eval 'path=(/opt/x $path)'": unreadPath, "alias x='path=(/opt/x)'": unreadPath, "set -A path /opt/x": unreadPath, "fpath=(/opt/x $fpath)": "", "cdpath=/opt": "", "typeset -U path PATH": "", `PATH="~/bin:$PATH"`: unreadPath,
	} {
		if got := statementsOf(t, ".zshrc", text+"\n"); got != want {
			t.Errorf("zsh %q: %q, want %q", text, got, want)
		}
	}
	for text, want := range map[string]string{
		"set path = ($path ~/bin)": "", "set path=($path $HOME/bin $home/x)": "", "setenv PATH ${PATH}:${HOME}/bin": "", "# set path = (/opt/x)": "",
		"alias rm 'rm -i'\nset prompt='[%n@%m %c]# '": "", "setenv MANPATH /opt/man": "", "set path = ($path /opt/x)": wrongPath, "set path = (. $path)": wrongPath,
		"setenv PATH /opt/x:$PATH": wrongPath, "if ($?x) set path = (/opt/x $path)": wrongPath, "set path = ($path $X/bin)": unreadPath, "set path[1] = /opt/x": unreadPath,
		"set path = ($path \\\n /opt/x)": wrongPath, "set -f path = ($path /opt/x)": wrongPath, "setenv PATH `x`": unreadPath, "alias p 'setenv PATH /opt/x'": unreadPath, "set path = ($path": unreadPath,
		"set x = 'a\\' ; set path = (/opt/x) # it's": wrongPath, "set x = \"a\\\" ; set path = (/opt/x)": wrongPath,
		"setenv PATH ${PATH}:~/bin": unreadPath, "setenv PATH ~/bin:${PATH}": "", "set path = (~/bin $path:q)": "", "set path = ($home:q/bin $path)": "", "set path = ($path:h ~/bin)": unreadPath, "setenv PATH $PATH:/opt/x": wrongPath,
		"set path=": unreadPath, `setenv PATH "$PATH":/opt/x`: wrongPath,
	} {
		if got := statementsOf(t, ".cshrc", text+"\n"); got != want {
			t.Errorf("csh %q: %q, want %q", text, got, want)
		}
	}
}

func TestUserUmaskStatements(t *testing.T) {
	t.Parallel()
	const wrongMask, unreadMask = "umask wrong", "umask unread"
	for text, want := range map[string]string{
		"umask 077": "", "umask 0077": "", "umask 0177": "", "umask 777": "", "umask": "", "umask -S": "", "x=$(umask)": "", "umask -S 077": "", "umask -- 077": "",
		"umask u=rwx,g=,o=": "", "umask go-rwx": "", "umask g=,o=": "", "umask a=,u+rwx": "", "# umask 022": "", "echo umask 022": "", "cat <<X\numask 022\nX": "",
		"command -v umask": "", "\\umask 077": "",
		"umask 022": wrongMask, "umask 22": wrongMask, "umask 0": wrongMask, "umask 0027": wrongMask, "umask 007": wrongMask, "umask 076": wrongMask, "umask -S 022": wrongMask, "umask -p 027": wrongMask, "umask '022'": wrongMask,
		"if [ $UID -gt 199 ]; then\n  umask 002\nelse umask 077; fi": wrongMask, "[ -n \"$PS1\" ] && umask 022": wrongMask, "(umask 022; make)": wrongMask, "f() { umask 022; }": wrongMask,
		"umask u=rwx,g=rx,o=": wrongMask, "umask g+r": wrongMask, "umask a+rx,o=": wrongMask, "builtin umask 022": wrongMask, "umask 077; umask 022": wrongMask, "\\umask 022": wrongMask, "u\"mask\" 022": wrongMask, "um\\\nask 022": wrongMask, "umask 022\r": wrongMask,
		"umask $MASK": unreadMask, "umask g-w": unreadMask, "umask 089": unreadMask, "umask 99999": unreadMask, "umask 77777777": unreadMask, "umask ''": unreadMask, "umask \"$(x)\"": unreadMask,
		"eval 'umask 022'": unreadMask, "alias u='umask 022'": unreadMask, "trap 'umask 022' USR1": unreadMask, "umask 077\nx='": unreadMask, "umask 077\nfi": unreadMask,
		"x=$(umask 022; make)": unreadMask, "umask; eval umask 000": unreadMask, "u=umask; $u 022": unreadMask, "alias u=umask\nu 022": unreadMask, "alias u='umask'": unreadMask, "u=\"umask\"\n$u 022": unreadMask, "u=\\umask": unreadMask, "alias u='builtin umask'": unreadMask,
		"alias u=' umask'\nu 022": unreadMask, "alias u='umask '": unreadMask, "alias u='command -p umask'": unreadMask, "${u:-umask} 022": unreadMask, "u=(umask); ${u[0]} 022": unreadMask, "u=$'umask'": unreadMask, "a=( \"umask\" )": unreadMask,
		"alias um='umask -S'": unreadMask, "MSG=\"umask is set by IT\"": "", "[[ $x == umask ]]": "", "[ \"$x\" = \"umask\" ]": "",
		"OLD=$(umask)": "", "UMASK=077": "", "echo \"umask=$(umask)\"": "", "x=1 # u=umask": "", "OLD=`umask`": "", "x=umasks": "", "# alias u=umask": "", "\"umask\" 077; eval umask 000": unreadMask, "umask 077; eval umask 000": unreadMask,
	} {
		if got := statementsOf(t, ".bashrc", text+"\n"); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	for text, want := range map[string]string{
		"umask 077": "", "umask": "", "# umask 022": "", "if ($uid > 99) umask 077": "", "umask 022": wrongMask, "if ($uid > 99) umask 022": wrongMask, "if (1) then\n umask 22\nendif": wrongMask,
		"umask 077 ; umask 022": wrongMask, "umask $x": unreadMask, "alias u 'umask 022'": unreadMask,
	} {
		if got := statementsOf(t, ".cshrc", text+"\n"); got != want {
			t.Errorf("csh %q: %q, want %q", text, got, want)
		}
	}
}

// TestUserScriptsAreBounded reads what any user can write to make a scan slow.
func TestUserScriptsAreBounded(t *testing.T) {
	// Not parallel: it measures time.
	for name, text := range map[string]string{
		"assignments on one line": "PATH=" + strings.Repeat("PATH=a;", maxUserText/7),
		"one long value":          strings.Repeat("PATH=", maxUserText/5),
		"text with assignments":   "x '" + strings.Repeat("PATH=$PATH ", maxUserText/11) + "'",
		"continued lines":         strings.Repeat("PATH=~/a:\\\n", maxUserText/11),
	} {
		for _, file := range []string{".bashrc", ".zshrc", ".cshrc"} {
			start := time.Now()
			got := statementsOf(t, file, text)
			if took := time.Since(start); took > time.Minute { // some tenths of a second; the race detector on a busy machine of the CI took 17 seconds
				t.Errorf("%s in %s took %s", name, file, took)
			}
			if got == "" && file != ".cshrc" && name != "text with assignments" {
				t.Errorf("%s in %s: nothing was found", name, file)
			}
		}
	}
}

// Many statements of one kind do not hide one of another.
func TestUserStatementsDoNotHideOthers(t *testing.T) {
	t.Parallel()
	for _, many := range []string{"PATH=$X\n", "umask $X\n", "PATH=/opt/x\n", "umask 022\n"} {
		for last, want := range map[string]string{"PATH=.\n": "path wrong", "umask 0\n": "umask wrong"} {
			if got := statementsOf(t, ".bashrc", strings.Repeat(many, 2*maxUserStatements)+last); !strings.Contains(got, want) {
				t.Errorf("%q after %q: no %s", last, many, want)
			}
		}
	}
}
