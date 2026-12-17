// Package config stores the selected strategy in %ProgramData%\dsk\config.json.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"dsk/internal/desync"
	"dsk/internal/doh"
)

type Config struct {
	Preset     string
	Custom     *desync.Strategy `json:",omitempty"`
	DoHServers []string
	VoiceFake  bool
}

func Default() Config {
	return Config{Preset: "tt", DoHServers: doh.DefaultServers, VoiceFake: true}
}

func Path() string {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		dir = `C:\ProgramData`
	}
	return filepath.Join(dir, "dsk", "config.json")
}

// Load returns Default() when the file does not exist.
func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Config{}, err
	}
	c := Default()
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func Save(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Strategy resolves Custom or Preset and applies VoiceFake.
func (c Config) Strategy() (desync.Strategy, error) {
	s, ok := desync.Strategy{}, true
	if c.Custom != nil {
		s = *c.Custom
	} else if s, ok = desync.PresetByName(c.Preset); !ok {
		return s, fmt.Errorf("bilinmeyen ayar: %q", c.Preset)
	}
	s.VoiceFake = c.VoiceFake
	return s, nil
}
