package config

import (
	"path/filepath"
	"reflect"
	"testing"

	"dsk/internal/desync"
	"dsk/internal/doh"
)

func TestConfig_DefaultWhenMissing(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope", "config.json"))
	if err != nil || c.Preset != "tt" || !c.VoiceFake || !reflect.DeepEqual(c.DoHServers, doh.DefaultServers) {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestConfig_SaveLoadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.json")
	want := Config{Preset: "vodafone", Custom: &desync.Strategy{Name: "x", Split: 3}, DoHServers: []string{"https://9.9.9.9/dns-query"}, VoiceFake: false}
	if err := Save(p, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestConfig_Strategy(t *testing.T) {
	c := Config{Preset: "vodafone", VoiceFake: false}
	s, err := c.Strategy()
	if err != nil || s.Split != 2 || s.VoiceFake {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := (Config{Preset: "yok"}).Strategy(); err == nil {
		t.Fatal("unknown preset accepted")
	}
}
