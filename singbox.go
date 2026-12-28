package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type DoHProvider struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Path       string `json:"path"`
}

var DoHProviders = []DoHProvider{
	{ID: "cloudflare", Name: "Cloudflare (1.1.1.1)", Server: "1.1.1.1", ServerPort: 443, Path: "/dns-query"},
	{ID: "google", Name: "Google (8.8.8.8)", Server: "8.8.8.8", ServerPort: 443, Path: "/dns-query"},
	{ID: "quad9", Name: "Quad9 (9.9.9.9)", Server: "9.9.9.9", ServerPort: 443, Path: "/dns-query"},
	{ID: "adguard", Name: "AdGuard (94.140.14.14)", Server: "94.140.14.14", ServerPort: 443, Path: "/dns-query"},
}

func lookupDoH(id string) DoHProvider {
	for _, p := range DoHProviders {
		if p.ID == id {
			return p
		}
	}
	return DoHProviders[0]
}

// hostHasIPv6 bilgisayarın internete açık (2000::/3) bir IPv6 adresi olup olmadığını söyler.
// Tünelin kendi adresi (fdfe::) bu aralıkta değildir, sonucu etkilemez.
func hostHasIPv6() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && isPublicIPv6(n.IP) {
			return true
		}
	}
	return false
}

func isPublicIPv6(ip net.IP) bool {
	return ip.To4() == nil && len(ip) == net.IPv6len && ip[0]&0xe0 == 0x20
}

// BuildSingBoxConfig sing-box ayarını üretir. captureV6 açıksa IPv6 trafiği de tünele alınır;
// IPv6'sı olmayan ağda kapalı tutulur, yoksa uygulamalar çalışmayan IPv6'yı dener.
func BuildSingBoxConfig(s Settings, captureV6 bool) ([]byte, error) {
	doh := lookupDoH(s.DoHServer)

	targetOutbound := "dpi-out"
	blockV6 := false // WireGuard profili IPv6 taşımıyorsa sızdırmak yerine engelle
	var endpoints []map[string]any

	if s.ConnMode == ConnModeWireGuard {
		wg, err := ParseWireGuardConf(s.WireGuardConf)
		if err != nil {
			return nil, err
		}
		peer := map[string]any{
			"address":     wg.EndpointHost,
			"port":        wg.EndpointPort,
			"public_key":  wg.PublicKey,
			"allowed_ips": wg.AllowedIPs,
		}
		if wg.PresharedKey != "" {
			peer["pre_shared_key"] = wg.PresharedKey
		}
		if wg.PersistentKeepalive > 0 {
			peer["persistent_keepalive_interval"] = wg.PersistentKeepalive
		}
		endpoints = append(endpoints, map[string]any{
			"type":        "wireguard",
			"tag":         "wg-out",
			"mtu":         wg.MTU,
			"address":     wg.Addresses,
			"private_key": wg.PrivateKey,
			"peers":       []map[string]any{peer},
		})
		targetOutbound = "wg-out"
		blockV6 = captureV6 && !wg.SupportsIPv6()
	}

	outbounds := []map[string]any{
		{
			"type": "direct",
			"tag":  "direct",
		},
	}

	// DNS configuration (sing-box 1.12+ / 1.14.4 format)
	dohServerCfg := map[string]any{
		"type":        "https",
		"tag":         "dns-doh",
		"server":      doh.Server,
		"server_port": doh.ServerPort,
		"path":        doh.Path,
	}
	if s.ConnMode == ConnModeWireGuard {
		dohServerCfg["detour"] = "wg-out"
	}

	dnsServers := []map[string]any{
		dohServerCfg,
		{
			"type": "local",
			"tag":  "dns-local",
		},
	}

	dnsRules := []map[string]any{}
	dnsFinal := "dns-local"

	domains := NormalizeDomains(s.Domains)
	apps := NormalizeApps(s.Apps)

	switch s.RouteMode {
	case RouteModeDomains:
		if len(domains) == 0 {
			return nil, fmt.Errorf(L("Alan adı bazlı mod için en az bir alan adı ekleyin (örn. discord.com)", "Add at least one domain for Domains mode (e.g. discord.com)"))
		}
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": domains,
			"action":        "route",
			"server":        "dns-doh",
		})
		dnsFinal = "dns-local"
	case RouteModeAppsInclude:
		if len(apps) == 0 {
			return nil, fmt.Errorf(L("Uygulama bazlı mod için en az bir uygulama seçin", "Select at least one app for Apps mode"))
		}
		dnsRules = append(dnsRules, map[string]any{
			"process_name": apps,
			"action":       "route",
			"server":       "dns-doh",
		})
		dnsFinal = "dns-local"
	case RouteModeAppsExclude:
		if len(apps) > 0 {
			dnsRules = append(dnsRules, map[string]any{
				"process_name": apps,
				"action":       "route",
				"server":       "dns-local",
			})
		}
		dnsFinal = "dns-doh"
	case RouteModeAll:
		dnsFinal = "dns-doh"
	default:
		return nil, fmt.Errorf(L("Bilinmeyen yönlendirme modu: %s", "Unknown routing mode: %s"), s.RouteMode)
	}

	// IPv6 engellenecekse adını da verme; uygulama beklemeden IPv4'e gitsin.
	// Uygulama modlarında DNS'i svchost sorduğu için bu yapılmaz, bağlantı aşağıda reddedilir.
	if blockV6 {
		noAAAA := map[string]any{
			"query_type": []string{"AAAA"},
			"action":     "predefined",
			"rcode":      "NOERROR",
		}
		switch s.RouteMode {
		case RouteModeDomains:
			noAAAA["domain_suffix"] = domains
			dnsRules = append([]map[string]any{noAAAA}, dnsRules...)
		case RouteModeAll:
			dnsRules = append([]map[string]any{noAAAA}, dnsRules...)
		}
	}

	// TUN inbound
	tunAddress := []string{"172.19.0.1/30"}
	if captureV6 {
		tunAddress = append(tunAddress, "fdfe:dcba:9876::1/126")
	}
	tunInbound := map[string]any{
		"type":         "tun",
		"tag":          "tun-in",
		"address":      tunAddress,
		"auto_route":   true,
		"strict_route": false,
		"stack":        "system",
	}
	var exclude []string
	// SIP programları (PJSIP: MicroSIP vb.) ses için bildirecekleri adresi 1.1.1.1'e giden yola
	// bakarak seçer; tünele girerse santrale 172.19.0.1 bildirir ve karşının sesi gelmez.
	// WireGuard'da geniş modlarda dışarıda bırakılmaz, yoksa 1.1.1.1 trafiği VPN dışına çıkar.
	if s.ConnMode == ConnModeDPI || s.RouteMode == RouteModeDomains {
		exclude = append(exclude, "1.1.1.1/32")
	}
	if s.BypassPrivateLAN {
		exclude = append(exclude,
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"169.254.0.0/16",
			"fc00::/7",
			"fe80::/10",
		)
	}
	if len(exclude) > 0 {
		tunInbound["route_exclude_address"] = exclude
	}

	// Route rules
	routeRules := []map[string]any{}
	if blockV6 && s.RouteMode != RouteModeDomains {
		// sniff'ten önce: bağlantı kurulmadan reddedilir, uygulama hemen IPv4'e döner.
		routeRules = append(routeRules, map[string]any{"port": 53, "action": "hijack-dns"})
		if s.BypassPrivateLAN {
			routeRules = append(routeRules, map[string]any{"ip_is_private": true, "outbound": "direct"})
		}
		reject := map[string]any{"ip_version": 6, "action": "reject", "no_drop": true}
		switch s.RouteMode {
		case RouteModeAppsInclude:
			reject["process_name"] = apps
		case RouteModeAppsExclude:
			if len(apps) > 0 {
				routeRules = append(routeRules, map[string]any{"process_name": apps, "outbound": "direct"})
			}
		}
		routeRules = append(routeRules, reject)
	}
	routeRules = append(routeRules,
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
	)
	if s.BypassPrivateLAN {
		routeRules = append(routeRules, map[string]any{
			"ip_is_private": true,
			"outbound":      "direct",
		})
	}

	makeDPIActionRule := func(match map[string]any) map[string]any {
		rule := map[string]any{
			"action": "route-options",
		}
		for k, v := range match {
			rule[k] = v
		}
		if s.DPIMethod == DPIMethodTLSFragment {
			rule["tls_fragment"] = true
			rule["tls_fragment_fallback_delay"] = "500ms"
		} else {
			rule["tls_record_fragment"] = true
		}
		return rule
	}

	// DPI yöntemi yalnız TCP'deki TLS'e uygulanır; QUIC reddedilince tarayıcı TCP'ye döner.
	// protocol eşleşmesi yalnız gerçek QUIC'i tutar, Discord sesi gibi diğer UDP'ye dokunmaz.
	addDPI := func(match map[string]any) {
		noQUIC := map[string]any{"protocol": "quic", "action": "reject", "no_drop": true}
		for k, v := range match {
			noQUIC[k] = v
		}
		routeRules = append(routeRules, noQUIC, makeDPIActionRule(match))
	}

	routeFinal := "direct"
	if s.ConnMode == ConnModeDPI {
		switch s.RouteMode {
		case RouteModeDomains:
			addDPI(map[string]any{
				"domain_suffix": domains,
			})
		case RouteModeAppsInclude:
			addDPI(map[string]any{
				"process_name": apps,
			})
		case RouteModeAppsExclude:
			if len(apps) > 0 {
				routeRules = append(routeRules, map[string]any{
					"process_name": apps,
					"outbound":     "direct",
				})
			}
			addDPI(nil)
		case RouteModeAll:
			addDPI(nil)
		}
		routeFinal = "direct"
	} else {
		switch s.RouteMode {
		case RouteModeDomains:
			if blockV6 {
				routeRules = append(routeRules, map[string]any{
					"domain_suffix": domains,
					"ip_version":    6,
					"action":        "reject",
					"no_drop":       true,
				})
			}
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": domains,
				"outbound":      targetOutbound,
			})
			routeFinal = "direct"
		case RouteModeAppsInclude:
			routeRules = append(routeRules, map[string]any{
				"process_name": apps,
				"outbound":     targetOutbound,
			})
			routeFinal = "direct"
		case RouteModeAppsExclude:
			if len(apps) > 0 {
				routeRules = append(routeRules, map[string]any{
					"process_name": apps,
					"outbound":     "direct",
				})
			}
			routeFinal = targetOutbound
		case RouteModeAll:
			routeFinal = targetOutbound
		}
	}

	cfg := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers":  dnsServers,
			"rules":    dnsRules,
			"final":    dnsFinal,
			"strategy": "prefer_ipv4",
		},
		"inbounds":  []map[string]any{tunInbound},
		"outbounds": outbounds,
		"route": map[string]any{
			"rules":                   routeRules,
			"final":                   routeFinal,
			"auto_detect_interface":   true,
			"default_domain_resolver": "dns-local",
		},
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}

	return json.MarshalIndent(cfg, "", "  ")
}

type TunnelManager struct {
	// opMu başlatma/durdurma işlemlerini sıraya sokar; mu yalnız alanları korur.
	opMu    sync.Mutex
	closed  bool // opMu ile korunur; kapanıştan sonra yeni tünel açılmaz
	findBin func() string

	mu          sync.Mutex
	cmd         *exec.Cmd
	done        chan struct{} // cmd tamamen bitince kapanır
	activeCfg   []byte        // çalışan sing-box'ın ayarı
	connected   bool
	connectedAt time.Time
	lastError   string
	logs        []string
	onChange    func(connected bool)
}

func NewTunnelManager(onChange func(connected bool)) *TunnelManager {
	return &TunnelManager{
		logs:     make([]string, 0, 200),
		onChange: onChange,
		findBin:  findSingBoxPath,
	}
}

func (tm *TunnelManager) appendLog(line string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if len(tm.logs) >= 250 {
		tm.logs = tm.logs[len(tm.logs)-200:]
	}
	tm.logs = append(tm.logs, line)
}

func (tm *TunnelManager) Logs() []string {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	out := make([]string, len(tm.logs))
	copy(out, tm.logs)
	return out
}

func (tm *TunnelManager) Status() (bool, int64, string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	var uptime int64
	if tm.connected && !tm.connectedAt.IsZero() {
		uptime = int64(time.Since(tm.connectedAt).Seconds())
	}
	return tm.connected, uptime, tm.lastError
}

func findSingBoxPath() string {
	exe, err := os.Executable()
	if err == nil {
		cand := filepath.Join(filepath.Dir(exe), "sing-box.exe")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if _, err := os.Stat("sing-box.exe"); err == nil {
		return "sing-box.exe"
	}
	return ""
}

var ansiSeq = regexp.MustCompile("\x1b\\[[0-9;]*m")

// checkConfig ayarı tüneli açmadan sing-box'a doğrulatır.
func checkConfig(sbPath, cfgPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sbPath, "check", "-c", cfgPath)
	configureHiddenProcess(cmd)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	detail := err.Error()
	if ctx.Err() != nil {
		detail = L("doğrulama zaman aşımına uğradı", "validation timed out")
	} else if text := strings.TrimSpace(ansiSeq.ReplaceAllString(string(out), "")); text != "" {
		lines := strings.Split(text, "\n")
		detail = strings.TrimSpace(lines[len(lines)-1])
	}
	return fmt.Errorf(L("sing-box ayarı kabul etmedi: %s", "sing-box rejected the configuration: %s"), detail)
}

// prepare yeni ayarı üretip doğrular. Çalışan tünele dokunmaz.
func (tm *TunnelManager) prepare(s Settings) (sbPath, cfgPath string, cfgBytes []byte, err error) {
	sbPath = tm.findBin()
	if sbPath == "" {
		return "", "", nil, fmt.Errorf(L("sing-box.exe bulunamadı. Uygulama klasöründe sing-box.exe olduğundan emin olun.", "sing-box.exe not found. Make sure it is in the same folder as the app."))
	}
	cfgBytes, err = BuildSingBoxConfig(s, hostHasIPv6())
	if err != nil {
		return "", "", nil, err
	}
	nextPath := filepath.Join(AppDataDir(), "sing-box-next.json")
	if err := os.WriteFile(nextPath, cfgBytes, 0o600); err != nil {
		return "", "", nil, err
	}
	if err := checkConfig(sbPath, nextPath); err != nil {
		_ = os.Remove(nextPath)
		return "", "", nil, err
	}
	cfgPath = filepath.Join(AppDataDir(), "sing-box-active.json")
	if err := os.Rename(nextPath, cfgPath); err != nil {
		return "", "", nil, err
	}
	return sbPath, cfgPath, cfgBytes, nil
}

// Start tüneli verilen ayarla açar; açıksa yeniden başlatır.
func (tm *TunnelManager) Start(s Settings) error {
	tm.opMu.Lock()
	defer tm.opMu.Unlock()
	return tm.startLocked(s)
}

// RestartIfRunning yalnız tünel açıksa yeni ayarla yeniden başlatır.
func (tm *TunnelManager) RestartIfRunning(s Settings) (bool, error) {
	tm.opMu.Lock()
	defer tm.opMu.Unlock()
	if conn, _, _ := tm.Status(); !conn {
		return false, nil
	}
	// Tünel ayarını etkilemeyen değişiklikte (ör. kullanılmayan liste) bağlantıyı kesme.
	if cfg, err := BuildSingBoxConfig(s, hostHasIPv6()); err == nil {
		tm.mu.Lock()
		same := bytes.Equal(cfg, tm.activeCfg)
		tm.mu.Unlock()
		if same {
			return false, nil
		}
	}
	if err := tm.startLocked(s); err != nil {
		return false, err
	}
	return true, nil
}

// startLocked opMu tutulurken çağrılır. Eski tünel ancak yeni ayar doğrulandıktan sonra kapanır.
func (tm *TunnelManager) startLocked(s Settings) error {
	if tm.closed {
		return fmt.Errorf(L("Uygulama kapanıyor", "The app is closing"))
	}
	fail := func(err error) error {
		tm.mu.Lock()
		if !tm.connected {
			tm.lastError = err.Error()
		}
		tm.mu.Unlock()
		return err
	}

	sbPath, cfgPath, cfgBytes, err := tm.prepare(s)
	if err != nil {
		return fail(err)
	}
	tm.stopLocked()

	cmd := exec.Command(sbPath, "run", "-c", cfgPath)
	configureHiddenProcess(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fail(err)
	}

	tm.appendLog(fmt.Sprintf(L("[%s] sing-box başlatılıyor (%s / %s)...", "[%s] starting sing-box (%s / %s)..."), time.Now().Format("15:04:05"), s.RouteMode, s.ConnMode))
	if err := cmd.Start(); err != nil {
		return fail(fmt.Errorf(L("sing-box başlatılamadı: %w", "could not start sing-box: %w"), err))
	}

	done := make(chan struct{})
	tm.mu.Lock()
	tm.cmd = cmd
	tm.done = done
	tm.activeCfg = cfgBytes
	tm.connected = true
	tm.connectedAt = time.Now()
	tm.lastError = ""
	tm.mu.Unlock()

	if tm.onChange != nil {
		tm.onChange(true)
	}

	var readers sync.WaitGroup
	readPipe := func(r io.Reader) {
		defer readers.Done()
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			tm.appendLog(sc.Text())
		}
		_, _ = io.Copy(io.Discard, r) // aşırı uzun satırda boru dolup süreç takılmasın
	}
	readers.Add(2)
	go readPipe(stdout)
	go readPipe(stderr)
	go func() {
		readers.Wait() // Wait boruları kapatır; önce son satırlar okunsun
		tm.handleExit(cmd, cmd.Wait())
		close(done)
	}()

	return nil
}

// handleExit süreç kendiliğinden bittiyse durumu günceller; Stop ile bittiyse bir şey yapmaz.
func (tm *TunnelManager) handleExit(c *exec.Cmd, waitErr error) {
	tm.mu.Lock()
	if tm.cmd != c {
		tm.mu.Unlock()
		return
	}
	tm.cmd = nil
	tm.connected = false
	if waitErr != nil {
		detail := waitErr.Error()
		for i := len(tm.logs) - 1; i >= 0; i-- {
			if tm.logs[i] != "" {
				detail = tm.logs[i]
				break
			}
		}
		tm.lastError = L("Tünel durdu: ", "Tunnel stopped: ") + detail
		tm.logs = append(tm.logs, L("[HATA] ", "[ERROR] ")+waitErr.Error())
	}
	tm.mu.Unlock()
	if tm.onChange != nil {
		tm.onChange(false)
	}
}

func (tm *TunnelManager) Stop() {
	tm.opMu.Lock()
	defer tm.opMu.Unlock()
	tm.stopLocked()
}

// Shutdown tüneli kapatır ve sırada bekleyen başlatmaları da engeller.
func (tm *TunnelManager) Shutdown() {
	tm.opMu.Lock()
	defer tm.opMu.Unlock()
	tm.closed = true
	tm.stopLocked()
}

func (tm *TunnelManager) stopLocked() {
	tm.mu.Lock()
	cmd, done := tm.cmd, tm.done
	tm.cmd = nil
	wasConnected := tm.connected
	tm.connected = false
	tm.mu.Unlock()

	if cmd != nil {
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			tm.appendLog(L("[HATA] sing-box 5 saniyede kapanmadı", "[ERROR] sing-box did not exit within 5 seconds"))
		}
		tm.appendLog(fmt.Sprintf(L("[%s] Tünel durduruldu.", "[%s] Tunnel stopped."), time.Now().Format("15:04:05")))
	}
	if wasConnected && tm.onChange != nil {
		tm.onChange(false)
	}
}
