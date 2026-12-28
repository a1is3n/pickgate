package main

import (
	"encoding/json"
	"testing"
)

func TestNormalizeDomains(t *testing.T) {
	got := NormalizeDomains([]string{
		"https://discord.com/channels/@me",
		"*.Discord.GG:443",
		"  discordapp.com  ",
		"discord.com",
		"invalid",
		"",
	})
	want := []string{"discord.com", "discord.gg", "discordapp.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestBuildSingBoxConfigs(t *testing.T) {
	sampleWG := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.0.2/24
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`

	cases := []struct {
		name string
		mod  func(*Settings)
	}{
		{"dpi_domains_default", func(s *Settings) {}},
		{"dpi_tls_fragment_all", func(s *Settings) {
			s.RouteMode = RouteModeAll
			s.DPIMethod = DPIMethodTLSFragment
		}},
		{"dpi_apps_include", func(s *Settings) {
			s.RouteMode = RouteModeAppsInclude
			s.Apps = []string{"chrome.exe", "Discord.exe"}
		}},
		{"dpi_apps_exclude", func(s *Settings) {
			s.RouteMode = RouteModeAppsExclude
			s.Apps = []string{"mstsc.exe"}
		}},
		{"wg_domains", func(s *Settings) {
			s.ConnMode = ConnModeWireGuard
			s.WireGuardConf = sampleWG
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := DefaultSettings()
			tc.mod(&s)
			raw, err := BuildSingBoxConfig(s, false)
			if err != nil {
				t.Fatalf("BuildSingBoxConfig failed: %v", err)
			}
			var parsed map[string]any
			if err := json.Unmarshal(raw, &parsed); err != nil {
				t.Fatalf("invalid json: %v", err)
			}
			if _, ok := parsed["inbounds"]; !ok {
				t.Fatal("missing inbounds")
			}
			if _, ok := parsed["route"]; !ok {
				t.Fatal("missing route")
			}
		})
	}
}
