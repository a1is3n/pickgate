package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func TestUITranslationsComplete(t *testing.T) {
	ui := string(uiHTML)
	m := regexp.MustCompile(`(?s)<script type="application/json" id="i18n">(.*?)</script>`).FindStringSubmatch(ui)
	if m == nil {
		t.Fatal("dictionary not found")
	}
	var dict map[string]map[string]string
	if err := json.Unmarshal([]byte(m[1]), &dict); err != nil {
		t.Fatal(err)
	}
	placeholders := regexp.MustCompile(`\{\d\}`)
	for a, b := range map[string]string{LangTR: LangEN, LangEN: LangTR} {
		for key, text := range dict[a] {
			other, ok := dict[b][key]
			if !ok || other == "" {
				t.Errorf("%s: missing in %s", key, b)
			}
			if len(placeholders.FindAllString(text, -1)) != len(placeholders.FindAllString(other, -1)) {
				t.Errorf("%s: placeholders differ", key)
			}
		}
	}
	rest := strings.Replace(ui, m[0], "", 1)
	used := map[string]bool{}
	for _, u := range regexp.MustCompile(`data-i18n(?:-ph)?="(\w+)"|\bt\('(\w+)'`).FindAllStringSubmatch(rest, -1) {
		used[u[1]+u[2]] = true
	}
	for key := range used {
		if dict[LangEN][key] == "" {
			t.Errorf("%s: used but not translated", key)
		}
	}
	for key := range dict[LangEN] {
		if !used[key] {
			t.Errorf("%s: translated but not used", key)
		}
	}
}

func TestSetLanguage(t *testing.T) {
	t.Cleanup(func() { setLanguage(LangTR) })
	for choice, want := range map[string]string{LangTR: LangTR, LangEN: LangEN, "": systemLang(), "xx": systemLang()} {
		setLanguage(choice)
		if got := currentLang(); got != want {
			t.Errorf("%q: %s, want %s", choice, got, want)
		}
	}
	setLanguage(LangEN)
	if got := SummarizeWireGuardConf("").Error; got != "No WireGuard profile loaded yet." {
		t.Errorf("error text not English: %s", got)
	}
	t.Logf("system language: %s", systemLang())
}
