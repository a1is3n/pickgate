package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	RouteModeDomains     = "domains"
	RouteModeAppsInclude = "apps_include"
	RouteModeAppsExclude = "apps_exclude"
	RouteModeAll         = "all"

	ConnModeDPI       = "dpi"
	ConnModeWireGuard = "wireguard"

	DPIMethodRecordFragment = "tls_record_fragment"
	DPIMethodTLSFragment    = "tls_fragment"
)

type Settings struct {
	RouteMode        string   `json:"route_mode"`
	ConnMode         string   `json:"conn_mode"`
	DPIMethod        string   `json:"dpi_method"`
	DoHServer        string   `json:"doh_server"`
	Domains          []string `json:"domains"`
	Apps             []string `json:"apps"`
	WireGuardConf    string   `json:"wireguard_conf"`
	WireGuardName    string   `json:"wireguard_name"`
	TestURL          string   `json:"test_url"`
	BypassPrivateLAN bool     `json:"bypass_private_lan"`
	Language         string   `json:"language"` // "tr", "en"; empty follows the system
}

type DomainPreset struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

var BuiltinPresets = []DomainPreset{
	{
		ID:   "discord",
		Name: "Discord",
		Domains: []string{
			"discord.com",
			"discord.gg",
			"discordapp.com",
			"discordapp.net",
			"discord.media",
			"discordcdn.com",
			"discordstatus.com",
			"dis.gd",
			"discord-attachments-uploads-prd.storage.googleapis.com",
		},
	},
	{
		ID:   "roblox",
		Name: "Roblox",
		Domains: []string{
			"roblox.com",
			"rbxcdn.com",
			"rbx.com",
		},
	},
	{
		ID:   "wattpad",
		Name: "Wattpad",
		Domains: []string{
			"wattpad.com",
			"w.tt",
		},
	},
	{
		ID:   "instagram",
		Name: "Instagram",
		Domains: []string{
			"instagram.com",
			"cdninstagram.com",
			"ig.me",
		},
	},
}

func DefaultSettings() Settings {
	return Settings{
		RouteMode:        RouteModeDomains,
		ConnMode:         ConnModeDPI,
		DPIMethod:        DPIMethodRecordFragment,
		DoHServer:        "cloudflare",
		Domains:          append([]string(nil), BuiltinPresets[0].Domains...),
		Apps:             []string{},
		WireGuardConf:    "",
		WireGuardName:    "",
		TestURL:          "https://discord.com/",
		BypassPrivateLAN: true,
	}
}

func AppDataDir() string {
	base := os.Getenv("APPDATA")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	dir := filepath.Join(base, "PickGate")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// migrateSettings programın eski adı DomainTunnel iken kaydedilen ayarları yeni klasöre kopyalar.
// Yeni ayar dosyası varsa dokunmaz, eski dosyayı silmez.
func migrateSettings() {
	dst := settingsFilePath()
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		return
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(AppDataDir()), "DomainTunnel", "settings.json"))
	if err == nil {
		_ = os.WriteFile(dst, raw, 0o600)
	}
}

func settingsFilePath() string {
	return filepath.Join(AppDataDir(), "settings.json")
}

func LoadSettings() Settings {
	migrateSettings()
	def := DefaultSettings()
	raw, err := os.ReadFile(settingsFilePath())
	if err != nil {
		return def
	}
	var s Settings
	if err := json.Unmarshal(raw, &s); err != nil {
		return def
	}
	if s.RouteMode == "" {
		s.RouteMode = def.RouteMode
	}
	if s.ConnMode == "" {
		s.ConnMode = def.ConnMode
	}
	if s.DPIMethod == "" {
		s.DPIMethod = def.DPIMethod
	}
	if s.DoHServer == "" {
		s.DoHServer = def.DoHServer
	}
	if s.TestURL == "" {
		s.TestURL = def.TestURL
	}
	if s.Domains == nil {
		s.Domains = []string{}
	}
	if s.Apps == nil {
		s.Apps = []string{}
	}
	s.Domains = NormalizeDomains(s.Domains)
	s.Apps = NormalizeApps(s.Apps)
	return s
}

func SaveSettings(s Settings) error {
	s.Domains = NormalizeDomains(s.Domains)
	s.Apps = NormalizeApps(s.Apps)
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsFilePath(), data, 0o600)
}

func NormalizeDomain(raw string) string {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexAny(d, "/?#"); idx >= 0 {
		d = d[:idx]
	}
	if idx := strings.Index(d, ":"); idx >= 0 {
		d = d[:idx]
	}
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	return d
}

func NormalizeDomains(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := NormalizeDomain(raw)
		if d == "" || !strings.Contains(d, ".") {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

func NormalizeApps(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		key := strings.ToLower(a)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, a)
	}
	return out
}
