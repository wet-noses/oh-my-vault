//go:build windows || linux

package main

import (
	"os"
	"path/filepath"
	"sync"
)

var finished = make(chan struct{})
var once sync.Once

func quitUI() { once.Do(func() { close(finished) }) }
func runUI(url string) {
	if err := openDesktop(url); err != nil {
		alert("Не удалось открыть браузер. Откройте ссылку на этом компьютере вручную.\n" + url)
	}
	<-finished
}
func showFile(path string) {
	if err := openDesktop(filepath.Dir(path)); err != nil {
		alert("Не удалось открыть папку.")
	}
}
func existingDir(dir string) bool {
	info, e := os.Stat(dir)
	return filepath.IsAbs(dir) && e == nil && info.IsDir()
}
func fallbackDir(home string) string {
	path := filepath.Join(home, "Downloads")
	if existingDir(path) {
		return path
	}
	return home
}
