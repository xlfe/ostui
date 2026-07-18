//go:build !linux

package tui

func startSwayVisibilityMonitor(_ <-chan struct{}, _ func(visible, known bool)) {}
