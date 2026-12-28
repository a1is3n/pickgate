package main

import "sync/atomic"

const (
	LangTR = "tr"
	LangEN = "en"
)

// langEN is true when user-visible text should be English.
var langEN atomic.Bool

// L returns the text in the active interface language.
func L(tr, en string) string {
	if langEN.Load() {
		return en
	}
	return tr
}

func currentLang() string { return L(LangTR, LangEN) }

// setLanguage applies the saved choice; anything but "tr" or "en" follows the system language.
func setLanguage(choice string) {
	if choice != LangTR && choice != LangEN {
		choice = systemLang()
	}
	langEN.Store(choice == LangEN)
}
