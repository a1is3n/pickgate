package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// newFakeManager gerçek sing-box yerine kabuk betiği kullanan bir yönetici kurar.
// Betik her "run" için PID'ini yazar; ayarda "reddet.test" geçerse "check" hata verir.
func newFakeManager(t *testing.T) (*TunnelManager, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("kabuk betiği gerekir")
	}
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	pids := filepath.Join(dir, "pids")
	bin := filepath.Join(dir, "sing-box.exe")
	script := `#!/bin/sh
if [ "$1" = check ]; then
  if grep -q reddet.test "$3"; then echo "FATAL sahte ret" >&2; exit 1; fi
  exit 0
fi
echo $$ >> "` + pids + `"
exec sleep 20
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tm := NewTunnelManager(nil)
	tm.findBin = func() string { return bin }
	t.Cleanup(tm.Shutdown)
	return tm, pids
}

func alivePIDs(t *testing.T, pids string) int {
	t.Helper()
	raw, _ := os.ReadFile(pids)
	n := 0
	for _, p := range strings.Fields(string(raw)) {
		if _, err := os.Stat("/proc/" + p); err == nil {
			n++
		}
	}
	return n
}

func waitAlive(t *testing.T, pids string, want int) {
	t.Helper()
	got := -1
	for i := 0; i < 100; i++ {
		if got = alivePIDs(t, pids); got == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("çalışan süreç %d, beklenen %d", got, want)
}

func TestConcurrentStartLeavesNoOrphan(t *testing.T) {
	tm, pids := newFakeManager(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tm.Start(DefaultSettings()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	waitAlive(t, pids, 1)
	tm.Stop()
	waitAlive(t, pids, 0)
	if conn, _, lastErr := tm.Status(); conn || lastErr != "" {
		t.Fatalf("bağlı=%v hata=%q", conn, lastErr)
	}
}

func TestInvalidSettingsKeepRunningTunnel(t *testing.T) {
	tm, pids := newFakeManager(t)
	if err := tm.Start(DefaultSettings()); err != nil {
		t.Fatal(err)
	}
	waitAlive(t, pids, 1)
	before, _ := os.ReadFile(pids)

	empty := DefaultSettings()
	empty.RouteMode = RouteModeAppsInclude // uygulama listesi boş
	rejected := DefaultSettings()
	rejected.Domains = []string{"reddet.test"} // sing-box check reddeder

	for _, s := range []Settings{empty, rejected} {
		restarted, err := tm.RestartIfRunning(s)
		if err == nil || restarted {
			t.Fatal("hatalı ayar kabul edildi")
		}
		if conn, _, _ := tm.Status(); !conn {
			t.Fatal("hatalı ayar çalışan tüneli düşürdü")
		}
	}
	waitAlive(t, pids, 1)
	if after, _ := os.ReadFile(pids); string(after) != string(before) {
		t.Fatal("tünel gereksiz yere yeniden başlatıldı")
	}
}

func TestRestartIfRunningWhenStopped(t *testing.T) {
	tm, pids := newFakeManager(t)
	restarted, err := tm.RestartIfRunning(DefaultSettings())
	if err != nil || restarted {
		t.Fatalf("restarted=%v err=%v", restarted, err)
	}
	waitAlive(t, pids, 0)
}

func TestNoStartAfterShutdown(t *testing.T) {
	tm, pids := newFakeManager(t)
	tm.Shutdown()
	if err := tm.Start(DefaultSettings()); err == nil {
		t.Fatal("kapanıştan sonra tünel başladı")
	}
	waitAlive(t, pids, 0)
}

func TestWireGuardAddressMask(t *testing.T) {
	conf := func(addr, allowed string) string {
		return "[Interface]\nPrivateKey = A\nAddress = " + addr +
			"\n[Peer]\nPublicKey = B\nEndpoint = 203.0.113.10:51820\nAllowedIPs = " + allowed + "\n"
	}
	cfg, err := ParseWireGuardConf(conf("10.8.0.2, fd00::2, 10.9.0.2/24", "10.0.0.5, ::/0"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Addresses, " "); got != "10.8.0.2/32 fd00::2/128 10.9.0.2/24" {
		t.Errorf("Address: %s", got)
	}
	if got := strings.Join(cfg.AllowedIPs, " "); got != "10.0.0.5/32 ::/0" {
		t.Errorf("AllowedIPs: %s", got)
	}
	for _, bad := range []string{"10.8.0", "10.8.0.2/33", "merhaba"} {
		if _, err := ParseWireGuardConf(conf(bad, "::/0")); err == nil {
			t.Errorf("geçersiz adres kabul edildi: %s", bad)
		}
	}
}

func TestRestartOnlyWhenConfigChanges(t *testing.T) {
	tm, pids := newFakeManager(t)
	s := DefaultSettings()
	if err := tm.Start(s); err != nil {
		t.Fatal(err)
	}
	s.Apps = []string{"chrome.exe"} // alan adı modunda kullanılmaz
	s.TestURL = "https://example.com/"
	if restarted, err := tm.RestartIfRunning(s); err != nil || restarted {
		t.Fatalf("gereksiz yeniden başlatma: restarted=%v err=%v", restarted, err)
	}
	s.RouteMode = RouteModeAll
	if restarted, err := tm.RestartIfRunning(s); err != nil || !restarted {
		t.Fatalf("mod değişti ama yeniden başlamadı: restarted=%v err=%v", restarted, err)
	}
	waitAlive(t, pids, 1)
}
