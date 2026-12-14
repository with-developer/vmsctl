package cli

import (
	"fmt"
	"os"
)

// env reads the environment variable VMSCTL_<name>. Until v1.0.0 the same setting was also read as HOSTLINT_<name>,
// its name before the project was renamed (ADR 0017). That name is no longer read, and it is not ignored either: when
// only the old variable is set, env fails with the new name to use, so a job that still sets it stops rather than
// going on without its token, pack or webhook. Only the name is in the error, never the value (a token).
func env(name string) (string, error) {
	v := os.Getenv("VMSCTL_" + name)
	if v == "" && os.Getenv("HOSTLINT_"+name) != "" {
		return "", fmt.Errorf("HOSTLINT_%s is no longer read since the project was renamed to vmsctl: set VMSCTL_%s instead", name, name)
	}
	return v, nil
}
