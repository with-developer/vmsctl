package main

import (
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// TestActionMetadata checks what the GitHub Marketplace requires of action.yml: it refuses to publish the action
// otherwise, which nobody sees before a release.
func TestActionMetadata(t *testing.T) {
	const descriptionLimit = 125 // the description must be shorter than this

	data, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
		Branding    struct {
			Icon  string `yaml:"icon"`
			Color string `yaml:"color"`
		} `yaml:"branding"`
	}
	if err := yaml.Unmarshal(data, &action); err != nil {
		t.Fatalf("action.yml: %v", err)
	}
	for field, value := range map[string]string{
		"name":           action.Name,
		"description":    action.Description,
		"branding.icon":  action.Branding.Icon,
		"branding.color": action.Branding.Color,
	} {
		if value == "" {
			t.Errorf("action.yml: %s is empty; the GitHub Marketplace needs it", field)
		}
	}
	if n := utf8.RuneCountInString(action.Description); n >= descriptionLimit {
		t.Errorf("action.yml: the description is %d characters; the GitHub Marketplace takes only fewer than %d", n, descriptionLimit)
	}
}
