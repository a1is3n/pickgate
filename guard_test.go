package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"
)

func TestGuard(t *testing.T) {
	const host = "127.0.0.1:5000"
	const token = "dogru-anahtar"
	h := guard(host, token, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name, path, host, origin, token string
		want                            int
	}{
		{"sayfa anahtarsiz acilir", "/", host, "", "", 200},
		{"sayfa yabanci host", "/", "evil.example", "", "", 403},
		{"api dogru anahtar", "/api/state", host, "", token, 200},
		{"api kendi origin", "/api/state", host, "http://" + host, token, 200},
		{"api anahtarsiz", "/api/state", host, "", "", 403},
		{"api yanlis anahtar", "/api/state", host, "", "yanlis", 403},
		{"api yabanci host", "/api/state", "evil.example:5000", "", token, 403},
		{"api yabanci origin", "/api/state", host, "https://evil.example", token, 403},
		{"api null origin", "/api/state", host, "null", token, 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, tc.path, nil)
			r.Host = tc.host
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.token != "" {
				r.Header.Set(tokenHeader, tc.token)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("kod %d, beklenen %d", w.Code, tc.want)
			}
		})
	}
}

func TestNewAPITokenUnique(t *testing.T) {
	a, errA := newAPIToken()
	b, errB := newAPIToken()
	if errA != nil || errB != nil || len(a) != 64 || a == b {
		t.Fatal("anahtar rastgele üretilmedi")
	}
}

// Arayüz kullanıcı verisini HTML olarak basmamalı: innerHTML yalnız temizlik için.
func TestUINoDynamicInnerHTML(t *testing.T) {
	raw, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	all := regexp.MustCompile(`(innerHTML|outerHTML|insertAdjacentHTML)[^\n]*`).FindAllString(string(raw), -1)
	for _, m := range all {
		if m != "innerHTML = '';" {
			t.Errorf("güvensiz HTML ataması: %s", m)
		}
	}
}
