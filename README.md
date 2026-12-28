# PickGate

**English** | [Türkçe](README.tr.md)

**You pick which traffic goes through which gate.**

PickGate is a small Windows tray app that tunnels only the sites or apps you choose. Everything else keeps using your normal connection. The networking is done by [sing-box](https://github.com/SagerNet/sing-box); PickGate generates its configuration and manages it.

> The app's interface is currently in Turkish only. The Turkish labels are given in parentheses below.

## Features

- **Three modes**
  - **Domains** (*Alan Adları*): only the sites on your list, with ready-made lists for Discord, Roblox, Wattpad and Instagram
  - **Apps** (*Uygulamalar*): only the selected apps, or everything except them
  - **Everything** (*Her Şey*): all traffic
- **Two methods**
  - **DPI:** fragments the TLS handshake and resolves DNS over HTTPS (DoH). No server needed; your IP address does not change.
  - **WireGuard:** uses your own `.conf` file.
- Option to keep the local network (printers, NAS, router) outside the tunnel
- With the DPI method, QUIC is rejected for the selected traffic so that browsers fall back to TCP, where fragmentation works
- Tray icon: green when connected, gray when not

## Installation

Requirements: 64-bit Windows 10/11 and administrator rights (needed for the virtual network adapter).

1. Download `PickGate-win64.zip` from the [latest release](https://github.com/a1is3n/pickgate/releases/latest) and extract it to a folder (or build it yourself as shown below).
2. Download the `windows-amd64` package from [sing-box releases](https://github.com/SagerNet/sing-box/releases). PickGate was tested with the 1.14 series.
3. Put `sing-box.exe` and, if present, `libcronet.dll` in the same folder as `PickGate.exe`.
4. Run `PickGate.exe`, accept the administrator prompt and click **Bağlan** (Connect).

Closing the window does not disconnect. To quit completely, right-click the tray icon and choose **Çıkış** (Exit).

## Building

Go 1.22 or later is enough; there are no other dependencies.

```sh
go test ./...
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o PickGate.exe .
```

In PowerShell, run `$env:GOOS="windows"; $env:GOARCH="amd64"` first and drop the assignments at the start of the second line.

## Good to know

- The DPI method is not a VPN: it does not hide your IP address or add encryption to your traffic. It is not guaranteed to work on every network.
- DNS queries may leave the tunnel in some cases. Do not rely on PickGate alone for privacy.
- IPv6 is tunneled if the computer has a public IPv6 address at the moment you connect. If your WireGuard profile does not carry IPv6, the selected IPv6 traffic is blocked. If you switch networks while connected, disconnect and connect again.
- For softphones such as MicroSIP, the address `1.1.1.1` is kept outside the tunnel with the DPI method and in Domains mode. With WireGuard in Apps or Everything mode, you may not hear the other side in these programs.
- The `DNS` line in your WireGuard file is not used.
- Settings, including your WireGuard private key, are stored **unencrypted** in `%APPDATA%\PickGate\settings.json`.
- The program is not code-signed, so Windows SmartScreen may show a warning.
- You are responsible for complying with your local laws and the rules of the network you use.

## Security

The interface runs only on `127.0.0.1`, on a port that changes at every launch. The local API requires a random key generated for each run and checks the Host and Origin headers.

## License

PickGate is licensed under [GPL-3.0](LICENSE).

sing-box is a separate project, distributed under its own license and not included in this repository. PickGate is not affiliated with sing-box, Discord or any other service mentioned here.
