package main

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type WireGuardConfig struct {
	PrivateKey          string   `json:"private_key"`
	Addresses           []string `json:"addresses"`
	DNS                 []string `json:"dns"`
	MTU                 int      `json:"mtu"`
	PublicKey           string   `json:"public_key"`
	PresharedKey        string   `json:"preshared_key"`
	EndpointHost        string   `json:"endpoint_host"`
	EndpointPort        int      `json:"endpoint_port"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

type WireGuardSummary struct {
	Valid    bool     `json:"valid"`
	Error    string   `json:"error,omitempty"`
	Endpoint string   `json:"endpoint,omitempty"`
	Address  []string `json:"address,omitempty"`
	DNS      []string `json:"dns,omitempty"`
	MTU      int      `json:"mtu,omitempty"`
}

// normalizePrefix maskesiz adrese /32 (IPv6'da /128) ekler; sing-box maskesiz adresi reddeder.
func normalizePrefix(raw string) (string, error) {
	if !strings.Contains(raw, "/") {
		addr, err := netip.ParseAddr(raw)
		if err != nil || addr.Zone() != "" {
			return "", fmt.Errorf(L("geçersiz IP adresi: %s", "invalid IP address: %s"), raw)
		}
		return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", fmt.Errorf(L("geçersiz IP adresi: %s", "invalid IP address: %s"), raw)
	}
	return p.String(), nil
}

func ParseWireGuardConf(raw string) (*WireGuardConfig, error) {
	cfg := &WireGuardConfig{
		MTU: 1420,
	}
	section := ""
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")

	for _, line := range lines {
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				cfg.PrivateKey = val
			case "address":
				for _, item := range strings.Split(val, ",") {
					item = strings.TrimSpace(item)
					if item != "" {
						p, err := normalizePrefix(item)
						if err != nil {
							return nil, fmt.Errorf("WireGuard Address: %w", err)
						}
						cfg.Addresses = append(cfg.Addresses, p)
					}
				}
			case "dns":
				for _, item := range strings.Split(val, ",") {
					item = strings.TrimSpace(item)
					if item != "" {
						cfg.DNS = append(cfg.DNS, item)
					}
				}
			case "mtu":
				if m, err := strconv.Atoi(val); err == nil && m >= 1200 && m <= 9000 {
					cfg.MTU = m
				}
			}
		case "peer":
			switch key {
			case "publickey":
				cfg.PublicKey = val
			case "presharedkey":
				cfg.PresharedKey = val
			case "endpoint":
				host, portStr, err := net.SplitHostPort(val)
				if err != nil {
					return nil, fmt.Errorf(L("Geçersiz Endpoint: %s", "Invalid Endpoint: %s"), val)
				}
				port, err := strconv.Atoi(portStr)
				if err != nil || port <= 0 || port > 65535 {
					return nil, fmt.Errorf(L("Geçersiz Endpoint portu: %s", "Invalid Endpoint port: %s"), portStr)
				}
				cfg.EndpointHost = host
				cfg.EndpointPort = port
			case "allowedips":
				for _, item := range strings.Split(val, ",") {
					item = strings.TrimSpace(item)
					if item != "" {
						p, err := normalizePrefix(item)
						if err != nil {
							return nil, fmt.Errorf("WireGuard AllowedIPs: %w", err)
						}
						cfg.AllowedIPs = append(cfg.AllowedIPs, p)
					}
				}
			case "persistentkeepalive":
				if k, err := strconv.Atoi(val); err == nil && k > 0 {
					cfg.PersistentKeepalive = k
				}
			}
		}
	}

	if cfg.PrivateKey == "" {
		return nil, fmt.Errorf(L("WireGuard dosyasında PrivateKey eksik", "PrivateKey is missing in the WireGuard file"))
	}
	if len(cfg.Addresses) == 0 {
		return nil, fmt.Errorf(L("WireGuard dosyasında Address eksik", "Address is missing in the WireGuard file"))
	}
	if cfg.PublicKey == "" {
		return nil, fmt.Errorf(L("WireGuard dosyasında Peer PublicKey eksik", "Peer PublicKey is missing in the WireGuard file"))
	}
	if cfg.EndpointHost == "" || cfg.EndpointPort == 0 {
		return nil, fmt.Errorf(L("WireGuard dosyasında Peer Endpoint eksik", "Peer Endpoint is missing in the WireGuard file"))
	}
	if len(cfg.AllowedIPs) == 0 {
		cfg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	return cfg, nil
}

// SupportsIPv6 profilin hem IPv6 adresi hem de IPv6 AllowedIPs içerdiğini söyler.
func (c *WireGuardConfig) SupportsIPv6() bool {
	hasV6 := func(list []string) bool {
		for _, p := range list {
			if strings.Contains(p, ":") {
				return true
			}
		}
		return false
	}
	return hasV6(c.Addresses) && hasV6(c.AllowedIPs)
}

func SummarizeWireGuardConf(raw string) WireGuardSummary {
	if strings.TrimSpace(raw) == "" {
		return WireGuardSummary{Valid: false, Error: L("Henüz WireGuard profili yüklenmedi.", "No WireGuard profile loaded yet.")}
	}
	cfg, err := ParseWireGuardConf(raw)
	if err != nil {
		return WireGuardSummary{Valid: false, Error: err.Error()}
	}
	return WireGuardSummary{
		Valid:    true,
		Endpoint: fmt.Sprintf("%s:%d", cfg.EndpointHost, cfg.EndpointPort),
		Address:  cfg.Addresses,
		DNS:      cfg.DNS,
		MTU:      cfg.MTU,
	}
}
