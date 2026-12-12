package main

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func appFixture(t *testing.T) *webApp {
	t.Helper()
	k := fixture(t)
	pub := k.PublicKey().Bytes()
	a, err := newWeb("127.0.0.1:55335", t.TempDir(), pub, fmt.Sprintf("%x", sha256.Sum256(pub)))
	if err != nil {
		t.Fatal(err)
	}
	a.detect = func() bool { return true }
	a.unlock = func(w []byte) ([]byte, error) {
		return hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), w)
	}
	return a
}
func call(a *webApp, path, mode, name string, b []byte, mods ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://"+a.host+path, bytes.NewReader(b))
	r.Header.Set("Origin", "http://"+a.host)
	r.Header.Set("X-OMV-Session", a.token)
	r.Header.Set("X-OMV-Mode", mode)
	r.Header.Set("X-OMV-Name", url.PathEscape(name))
	r.Header.Set("Content-Type", "application/octet-stream")
	for _, m := range mods {
		m(r)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}
func TestWebFlow(t *testing.T) {
	a := appFixture(t)
	d := a.st.Folder
	payload := bytes.Repeat([]byte("Hello, OMV!"), 200000)
	name := "Пример 1 + 3% & #4.txt"
	if e := os.WriteFile(filepath.Join(d, name), []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	w := call(a, "/run", "encrypt", name, payload)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	b, err := os.ReadFile(filepath.Join(d, name+".omvpq"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, payload[:128]) || string(b[:8]) != magic {
		t.Fatal("format")
	}
	w = call(a, "/run", "decrypt", name+".omvpq", b)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	var response map[string]string
	if e := json.Unmarshal(w.Body.Bytes(), &response); e != nil {
		t.Fatal(e)
	}
	if response["name"] != "Пример 1 + 3% & #4 (1).txt" {
		t.Fatal(response)
	}
	original, _ := os.ReadFile(filepath.Join(d, name))
	restored, _ := os.ReadFile(filepath.Join(d, response["name"]))
	if string(original) != "original" || !bytes.Equal(payload, restored) {
		t.Fatal("output mismatch")
	}
	b[len(b)-1] ^= 1
	if call(a, "/run", "decrypt", "bad.omvpq", b).Code != 400 {
		t.Fatal("tag")
	}
	a.canceled.Store(true)
	a.unlock = func(w []byte) ([]byte, error) { a.canceled.Store(true); return make([]byte, 32), nil }
	if call(a, "/run", "decrypt", "stop.omvpq", b).Code != 400 {
		t.Fatal("cancel")
	}
	files, _ := os.ReadDir(d)
	if len(files) != 3 {
		t.Fatal("partial output", files)
	}
	if call(a, "/run", "encrypt", "empty", nil).Code != 200 {
		t.Fatal("empty")
	}
}
func TestWebBoundaries(t *testing.T) {
	a := appFixture(t)
	if _, err := newWeb(a.host, a.st.Folder, a.pub, strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted wrong key")
	}
	for _, m := range []func(*http.Request){
		func(r *http.Request) { r.Host = "localhost" },
		func(r *http.Request) { r.Header.Set("Origin", "https://external.invalid") },
		func(r *http.Request) { r.Header.Del("X-OMV-Session") },
		func(r *http.Request) { r.Header.Del("Origin") },
	} {
		if call(a, "/run", "encrypt", "safe", nil, m).Code != 403 {
			t.Fatal("access control")
		}
	}
	for _, s := range []string{"", "..", "/a", "../b", "c\\d", "a:b", "a\n", "\x00"} {
		if call(a, "/run", "encrypt", s, nil).Code != 400 {
			t.Fatal("name", s)
		}
	}
	for _, path := range []string{"/", "/app.css", "/app.js", "/mark.svg", "/board.pub", "/init", "/../"} {
		r := httptest.NewRequest("GET", "http://"+a.host+path, nil)
		out := httptest.NewRecorder()
		a.ServeHTTP(out, r)
		if path == "/board.pub" || path == "/init" || path == "/../" {
			if out.Code != 404 {
				t.Fatal(path)
			}
			continue
		}
		if out.Code != 200 || out.Header().Get("Content-Security-Policy") == "" || strings.Contains(out.Body.String(), a.token) {
			t.Fatal(path)
		}
	}
	if call(a, "/state", "", "", nil).Code != 200 {
		t.Fatal("state")
	}
	changed := t.TempDir()
	a.choose = func() string { return changed }
	if call(a, "/folder", "", "", nil).Code != 200 || a.st.Folder != changed {
		t.Fatal("folder")
	}
	if call(a, "/run", "init", "x", nil).Code != 400 {
		t.Fatal("unexpected command")
	}
}
func TestPublicFileWithCLI(t *testing.T) {
	p := os.Getenv("OMV_PUBLIC")
	if p == "" {
		t.Skip("no board file")
	}
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	a, e := newWeb("127.0.0.1:55335", t.TempDir(), b, os.Getenv("OMV_SHA"))
	if e != nil {
		t.Fatal(e)
	}
	if w := call(a, "/run", "encrypt", "test.txt", []byte("hello")); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	in, e := os.Open(a.lastPath)
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	h := make([]byte, headerSize)
	if _, e = io.ReadFull(in, h); e != nil || string(h[:8]) != magic {
		t.Fatal("bad header")
	}
}
