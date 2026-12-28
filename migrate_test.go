package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateSettings(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APPDATA", base)
	old := filepath.Join(base, "DomainTunnel", "settings.json")
	if err := os.MkdirAll(filepath.Dir(old), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte(`{"route_mode":"all"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadSettings().RouteMode; got != RouteModeAll {
		t.Fatalf("eski ayar taşınmadı: %s", got)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatal("eski ayar dosyası silinmemeli")
	}

	s := DefaultSettings()
	s.RouteMode = RouteModeAppsExclude
	if err := SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if got := LoadSettings().RouteMode; got != RouteModeAppsExclude {
		t.Fatalf("yeni ayarın üzerine yazıldı: %s", got)
	}
}
