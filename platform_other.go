//go:build !windows

package main

import "os/exec"

type TrayApp struct{}

func (t *TrayApp) SetConnected(bool) {}

func configureHiddenProcess(cmd *exec.Cmd) {}
func IsRunningAsAdmin() bool               { return true }
func RelaunchAsAdmin() bool                { return false }
func ListRunningProcesses() []string       { return []string{} }
func OpenUIWindow(url string)              {}
func RunTray(onShow, onToggle, onQuit func()) *TrayApp {
	return &TrayApp{}
}
