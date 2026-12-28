package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
)

const wgV4Conf = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.0.2/24
[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
`

const wgV6Conf = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.0.2/24, fd00::2
[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=
Endpoint = 203.0.113.10:51820
`

type builtConfig struct {
	DNS struct {
		Rules []map[string]any `json:"rules"`
	} `json:"dns"`
	Inbounds []struct {
		Address []string `json:"address"`
		Exclude []string `json:"route_exclude_address"`
	} `json:"inbounds"`
	Route struct {
		Rules []map[string]any `json:"rules"`
	} `json:"route"`
}

// TestV6AndQUICRules tüm yöntem/mod/IPv6 birleşimlerini kurar.
// DT_CONFIG_DIR verilirse ayarlar `sing-box check` için oraya da yazılır.
func TestV6AndQUICRules(t *testing.T) {
	methods := []struct {
		name, conn, wg string
	}{{"dpi", ConnModeDPI, ""}, {"wg4", ConnModeWireGuard, wgV4Conf}, {"wg6", ConnModeWireGuard, wgV6Conf}}
	for _, m := range methods {
		for _, mode := range []string{RouteModeDomains, RouteModeAppsInclude, RouteModeAppsExclude, RouteModeAll} {
			for _, v6 := range []bool{false, true} {
				for _, lan := range []bool{false, true} {
					name := m.name + "_" + mode
					if v6 {
						name += "_v6"
					}
					if lan {
						name += "_lan"
					}
					t.Run(name, func(t *testing.T) {
						s := DefaultSettings()
						s.ConnMode, s.RouteMode, s.WireGuardConf, s.BypassPrivateLAN = m.conn, mode, m.wg, lan
						s.Apps = []string{"chrome.exe"}
						raw, err := BuildSingBoxConfig(s, v6)
						if err != nil {
							t.Fatal(err)
						}
						if dir := os.Getenv("DT_CONFIG_DIR"); dir != "" {
							if err := os.WriteFile(filepath.Join(dir, name+".json"), raw, 0o600); err != nil {
								t.Fatal(err)
							}
						}
						var c builtConfig
						if err := json.Unmarshal(raw, &c); err != nil {
							t.Fatal(err)
						}
						if got := len(c.Inbounds[0].Address) == 2; got != v6 {
							t.Errorf("tünelde IPv6 adresi: %v, beklenen %v", got, v6)
						}
						sip := false
						for _, a := range c.Inbounds[0].Exclude {
							sip = sip || a == "1.1.1.1/32"
						}
						if want := m.name == "dpi" || mode == RouteModeDomains; sip != want {
							t.Errorf("1.1.1.1 tünel dışında: %v, beklenen %v", sip, want)
						}
						quic, block := 0, 0
						for _, r := range c.Route.Rules {
							if r["action"] != "reject" {
								continue
							}
							if r["protocol"] == "quic" {
								quic++
							}
							if r["ip_version"] == float64(6) {
								block++
							}
							_, hasDomain := r["domain_suffix"]
							_, hasProc := r["process_name"]
							if hasDomain != (mode == RouteModeDomains) || hasProc != (mode == RouteModeAppsInclude) {
								t.Errorf("reddetme kuralının kapsamı yanlış: %v", r)
							}
						}
						if want := m.name == "dpi"; (quic == 1) != want {
							t.Errorf("QUIC kuralı %d adet, DPI=%v", quic, want)
						}
						if want := m.name == "wg4" && v6; (block == 1) != want {
							t.Errorf("IPv6 engeli %d adet, beklenen %v", block, want)
						}
					})
				}
			}
		}
	}
}

func TestIsPublicIPv6(t *testing.T) {
	for ip, want := range map[string]bool{
		"2a02:e0::1": true, "2001:db8::1": true,
		"fe80::1": false, "fdfe:dcba:9876::1": false, "::1": false, "192.168.1.10": false,
	} {
		if got := isPublicIPv6(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %v, beklenen %v", ip, got, want)
		}
	}
}
