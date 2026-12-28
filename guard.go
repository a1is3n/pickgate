package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
)

const (
	tokenHeader  = "X-PickGate-Token"
	maxBodyBytes = 1 << 20
)

// newAPIToken her çalıştırmada yeni bir oturum anahtarı üretir.
func newAPIToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// guard yerel HTTP sunucusunu korur:
//   - Host başlığı tam olarak dinlenen adres olmalı (DNS rebinding'e karşı),
//   - Origin varsa kendi sayfamız olmalı (başka sitelerden gelen isteklere karşı),
//   - /api/ istekleri oturum anahtarını taşımalı.
//
// Anahtar arayüze URL'nin # kısmında verilir; bu kısım sunucuya ve günlüklere gitmez.
func guard(host, token string, next http.Handler) http.Handler {
	deny := func(w http.ResponseWriter, msg string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")

		if r.Host != host {
			deny(w, L("Geçersiz istek adresi.", "Invalid request address."))
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+host {
			deny(w, L("Bu kaynaktan gelen isteklere izin verilmiyor.", "Requests from this origin are not allowed."))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			got := r.Header.Get(tokenHeader)
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				deny(w, L("Oturum geçersiz. Pencereyi tepsi simgesinden yeniden açın.", "Invalid session. Reopen the window from the tray icon."))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}
