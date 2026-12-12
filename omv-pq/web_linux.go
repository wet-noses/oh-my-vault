package main

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func publish(from, to string) error {
	err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	if err == unix.ENOSYS || err == unix.EINVAL || err == unix.EOPNOTSUPP {
		return os.Link(from, to)
	}
	return err
}
func openDesktop(target string) error {
	cmd := exec.Command("/usr/bin/xdg-open", target)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		if err := cmd.Wait(); err != nil {
			alert("Не удалось открыть ссылку или папку.\n" + target)
		}
	}()
	return nil
}
func alert(s string) {
	fmt.Fprintln(os.Stderr, s)
	_ = exec.Command("/usr/bin/zenity", "--error", "--no-markup", "--title=Oh My Vault", "--text="+s).Run()
}
func downloadFolder(home string) string {
	out, e := exec.Command("/usr/bin/xdg-user-dir", "DOWNLOAD").Output()
	if dir := strings.TrimSuffix(string(out), "\n"); e == nil && existingDir(dir) {
		return filepath.Clean(dir)
	}
	return fallbackDir(home)
}
func chooseFolder() string {
	out, err := exec.Command("/usr/bin/zenity", "--file-selection", "--directory", "--title=Куда сохранить результат").Output()
	if err != nil {
		return ""
	}
	dir := strings.TrimSuffix(string(out), "\n")
	if !existingDir(dir) {
		return ""
	}
	return dir
}
