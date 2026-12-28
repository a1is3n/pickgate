package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed ui.html
var uiHTML []byte

var osExitFunc = func() {
	os.Exit(0)
}

type AppStateResponse struct {
	Connected    bool             `json:"connected"`
	UptimeSec    int64            `json:"uptime_sec"`
	LastError    string           `json:"last_error"`
	IsAdmin      bool             `json:"is_admin"`
	SingBoxFound bool             `json:"singbox_found"`
	Settings     Settings         `json:"settings"`
	WGSummary    WireGuardSummary `json:"wg_summary"`
	Presets      []DomainPreset   `json:"presets"`
	DoHProviders []DoHProvider    `json:"doh_providers"`
	Logs         []string         `json:"logs"`
	Lang         string           `json:"lang"`
}

func main() {
	// Optional CLI helper to dump sample sing-box configs for offline verification
	if len(os.Args) >= 3 && os.Args[1] == "--dump-test-configs" {
		outDir := os.Args[2]
		_ = os.MkdirAll(outDir, 0o755)
		s1 := DefaultSettings()
		b1, err := BuildSingBoxConfig(s1, true)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dpi config error:", err)
			os.Exit(1)
		}
		_ = os.WriteFile(filepath.Join(outDir, "test-dpi-domains.json"), b1, 0o644)

		s2 := DefaultSettings()
		s2.ConnMode = ConnModeWireGuard
		s2.RouteMode = RouteModeDomains
		s2.WireGuardConf = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.8.0.2/24\nDNS = 1.1.1.1\nMTU = 1420\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
		b2, err := BuildSingBoxConfig(s2, true)
		if err != nil {
			fmt.Fprintln(os.Stderr, "wg config error:", err)
			os.Exit(1)
		}
		_ = os.WriteFile(filepath.Join(outDir, "test-wg-domains.json"), b2, 0o644)
		fmt.Println("Wrote test configs to", outDir)
		return
	}

	// Auto-elevate on Windows so sing-box TUN can start cleanly
	if !IsRunningAsAdmin() {
		if RelaunchAsAdmin() {
			return
		}
	}

	var mu sync.Mutex
	settings := LoadSettings()
	setLanguage(settings.Language)
	var tray *TrayApp

	tm := NewTunnelManager(func(connected bool) {
		if tray != nil {
			tray.SetConnected(connected)
		}
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, L("HTTP sunucu başlatılamadı:", "Could not start the HTTP server:"), err)
		os.Exit(1)
	}
	token, err := newAPIToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, L("Oturum anahtarı üretilemedi:", "Could not create the session key:"), err)
		os.Exit(1)
	}
	host := ln.Addr().String()
	uiURL := "http://" + host + "/#" + token

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(uiHTML)
	})

	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cur := settings
		mu.Unlock()
		conn, up, lastErr := tm.Status()
		writeJSON(w, http.StatusOK, AppStateResponse{
			Connected:    conn,
			UptimeSec:    up,
			LastError:    lastErr,
			IsAdmin:      IsRunningAsAdmin(),
			SingBoxFound: findSingBoxPath() != "",
			Settings:     cur,
			WGSummary:    SummarizeWireGuardConf(cur.WireGuardConf),
			Presets:      BuiltinPresets,
			DoHProviders: DoHProviders,
			Logs:         tm.Logs(),
			Lang:         currentLang(),
		})
	})

	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": L("POST gerekli", "POST required")})
			return
		}
		var next Settings
		if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": L("Geçersiz JSON: ", "Invalid JSON: ") + err.Error()})
			return
		}
		next.Domains = NormalizeDomains(next.Domains)
		next.Apps = NormalizeApps(next.Apps)
		if err := SaveSettings(next); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": L("Kaydedilemedi: ", "Could not save: ") + err.Error()})
			return
		}
		mu.Lock()
		settings = next
		mu.Unlock()
		oldLang := currentLang()
		setLanguage(next.Language)
		if tray != nil && currentLang() != oldLang {
			tray.Refresh()
		}

		// If currently connected, hot-restart tunnel with new settings
		restarted, err := tm.RestartIfRunning(next)
		if err != nil {
			msg := err.Error()
			if conn, _, _ := tm.Status(); conn {
				msg = L("Tünel önceki ayarla çalışmaya devam ediyor. ", "The tunnel keeps running with the previous settings. ") + msg
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarted": false, "error": msg})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarted": restarted})
	})

	mux.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": L("POST gerekli", "POST required")})
			return
		}
		mu.Lock()
		cur := settings
		mu.Unlock()
		if err := tm.Start(cur); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": L("POST gerekli", "POST required")})
			return
		}
		tm.Stop()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Pencere bu isteği açık tutar; program kapanınca bağlantı kopar ve pencere kendini kapatır.
	mux.HandleFunc("/api/alive", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})

	mux.HandleFunc("/api/processes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"processes": ListRunningProcesses()})
	})

	mux.HandleFunc("/api/parse-wg", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Conf string `json:"conf"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, SummarizeWireGuardConf(req.Conf))
	})

	mux.HandleFunc("/api/test", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			URL string `json:"url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		target := strings.TrimSpace(req.URL)
		if target == "" {
			mu.Lock()
			target = settings.TestURL
			mu.Unlock()
		}
		if !strings.HasPrefix(target, "https://") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": L("Test adresi https:// ile başlamalı.", "The test address must start with https://.")})
			return
		}
		client := &http.Client{Timeout: 6 * time.Second}
		start := time.Now()
		resp, err := client.Get(target)
		ms := time.Since(start).Milliseconds()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "ms": ms, "error": err.Error()})
			return
		}
		_ = resp.Body.Close()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": resp.StatusCode, "ms": ms})
	})

	go func() {
		_ = http.Serve(ln, guard(host, token, mux))
	}()

	tray = RunTray(
		func() { OpenUIWindow(uiURL) },
		func() {
			conn, _, _ := tm.Status()
			if conn {
				tm.Stop()
			} else {
				mu.Lock()
				cur := settings
				mu.Unlock()
				_ = tm.Start(cur)
			}
		},
		func() {
			tm.Shutdown()
		},
	)

	// Open the GUI window on startup
	go func() {
		time.Sleep(150 * time.Millisecond)
		OpenUIWindow(uiURL)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	tm.Shutdown()
}
