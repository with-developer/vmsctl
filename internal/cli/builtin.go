package cli

import (
	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// contentLoader returns the built-in checks and profiles, to which the caller can add a policy pack: the maps of the content
// are its own. The commands are given the loader, so that the tests, which run hundreds of commands in one process, can read
// the rules once. The program's is loadBuiltin.
type contentLoader func() (*engine.Content, error)

// loadBuiltin reads and validates the content that is embedded in the binary.
func loadBuiltin() (*engine.Content, error) { return engine.Load(rules.FS, profiles.FS) }
