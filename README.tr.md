# PickGate

[English](README.md) | **Türkçe**

**Hangi trafik hangi kapıdan geçsin, sen seç.**

PickGate, yalnız seçtiğin siteleri ya da uygulamaları tünele alan küçük bir Windows tepsi uygulamasıdır. Geri kalan trafik normal yolundan devam eder. Ağ işini [sing-box](https://github.com/SagerNet/sing-box) yapar; PickGate onun ayarını üretir ve yönetir.

## Özellikler

- **Üç mod**
  - **Alan Adları:** yalnız listedeki siteler (Discord, Roblox, Wattpad ve Instagram için hazır listeler var)
  - **Uygulamalar:** yalnız seçili uygulamalar ya da seçililer hariç her şey
  - **Her Şey:** tüm trafik
- **İki yöntem**
  - **DPI:** TLS el sıkışmasını parçalar, DNS'i şifreli (DoH) sorar. Sunucu gerekmez, IP adresin değişmez.
  - **WireGuard:** kendi `.conf` dosyanı kullanır.
- Yerel ağı (yazıcı, NAS, modem) tünelin dışında tutma seçeneği
- DPI yönteminde seçili trafiğin QUIC'i reddedilir, tarayıcı parçalamanın işe yaradığı TCP'ye döner
- Tepsi simgesi: yeşil bağlı, gri bağlı değil
- Türkçe ve İngilizce arayüz: Windows'un diline uyar, Ayarlar'dan değiştirilebilir

## Kurulum

Gerekenler: 64 bit Windows 10/11 ve yönetici yetkisi (sanal ağ kartı için).

1. [Son sürümden](https://github.com/a1is3n/pickgate/releases/latest) `PickGate-win64.zip` dosyasını indirip bir klasöre aç (istersen aşağıdaki gibi kendin derle).
2. [sing-box sürümlerinden](https://github.com/SagerNet/sing-box/releases) `windows-amd64` paketini indir. PickGate 1.14 serisiyle denendi.
3. Paketteki `sing-box.exe` ve varsa `libcronet.dll` dosyalarını `PickGate.exe` ile aynı klasöre koy.
4. `PickGate.exe` dosyasını çalıştır, yönetici onayını ver, **Bağlan**'a bas.

Pencereyi kapatmak bağlantıyı kesmez. Tamamen kapatmak için tepsi simgesine sağ tıklayıp **Çıkış**'ı seç.

## Derleme

Go 1.22 ya da üstü yeterli, başka bağımlılık yok.

```sh
go test ./...
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o PickGate.exe .
```

PowerShell'de ikinci satırdan önce `$env:GOOS="windows"; $env:GOARCH="amd64"` yaz ve satırın başındaki atamaları çıkar.

## Bilinmesi gerekenler

- DPI yöntemi VPN değildir: IP adresini gizlemez, trafiği ayrıca şifrelemez. Her ağda çalışacağı garanti değildir.
- DNS sorguları bazı durumlarda tünelin dışına çıkabilir. Gizlilik için tek başına güvenme.
- IPv6, bağlanma anında bilgisayarda genel bir IPv6 adresi varsa tünele alınır. WireGuard profili IPv6 taşımıyorsa seçili IPv6 trafiği engellenir. Bağlıyken ağ değiştirirsen bağlantıyı kesip yeniden kur.
- İnternet telefonu programları (MicroSIP gibi) için `1.1.1.1` adresi DPI yönteminde ve Alan Adları modunda tünelin dışında tutulur. WireGuard ile Uygulamalar ya da Her Şey modunda bu programlarda karşının sesi gelmeyebilir.
- WireGuard dosyandaki `DNS` satırı kullanılmaz.
- Ayarlar, WireGuard özel anahtarı dahil, `%APPDATA%\PickGate\settings.json` içinde **şifresiz** durur.
- Program imzasızdır; Windows SmartScreen uyarı gösterebilir.
- Bulunduğun yerin yasalarına ve kullandığın ağın kurallarına uymak senin sorumluluğundadır.

## Güvenlik

Arayüz yalnız `127.0.0.1` üzerinde, her açılışta değişen bir portta çalışır. Yerel API her çalıştırmada üretilen rastgele bir anahtar ister, Host ve Origin başlıklarını denetler.

## Lisans

PickGate [GPL-3.0](LICENSE) ile lisanslıdır.

sing-box ayrı bir projedir, kendi lisansıyla dağıtılır ve bu depoda yer almaz. PickGate'in sing-box, Discord ya da adı geçen diğer hizmetlerle bir bağı yoktur.
