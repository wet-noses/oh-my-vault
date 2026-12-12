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
	a := emptyApp(t)
	confirm(t, a, pub)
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
	r.Header.Set("X-OMV-Key", a.st.Key)
	r.Header.Set("X-OMV-Current", a.st.Key)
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
	a := emptyApp(t)
	confirm(t, a, b)
	if a.st.Key != os.Getenv("OMV_SHA") {
		t.Fatal("unexpected public key")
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

func emptyApp(t *testing.T) *webApp {
	t.Helper()
	a := newWeb("127.0.0.1:55335", t.TempDir(), filepath.Join(t.TempDir(), "OMV", "recipient-v1"))
	a.detect = func() bool { return false }
	return a
}
func tokenKey(id string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("X-OMV-Key", id) }
}
func confirm(t *testing.T, a *webApp, b []byte) {
	t.Helper()
	id := fmt.Sprintf("%x", sha256.Sum256(b))
	result := call(a, "/key/preview", "", "", b)
	if result.Code != 200 || strings.TrimSpace(result.Body.String()) != `"`+id+`"` {
		t.Fatal(result.Body)
	}
	w := call(a, "/key/save", "", "", nil, tokenKey(id))
	if w.Code != 200 || a.st.Key != id {
		t.Fatal(w.Body)
	}
}
func TestRecipientLifecycle(t *testing.T) {
	a := emptyApp(t)
	pub := fixture(t).PublicKey().Bytes()
	if a.st.Key != "" || a.pub != nil {
		t.Fatal("app includes a key")
	}
	if call(a, "/run", "encrypt", "x", []byte("test")).Code != 400 {
		t.Fatal("encrypt without public key")
	}
	if list, _ := os.ReadDir(a.st.Folder); len(list) != 0 {
		t.Fatal("file created")
	}
	if call(a, "/key/preview", "", "", pub).Code != 200 || a.st.Key != "" {
		t.Fatal("preview was activated")
	}
	if call(a, "/key/save", "", "", nil, tokenKey("invalid")).Code != 400 {
		t.Fatal("wrong confirmation")
	}
	if call(a, "/run", "encrypt", "x", nil, tokenKey(fingerprint(pub))).Code != 400 {
		t.Fatal("unconfirmed key")
	}
	confirm(t, a, pub)
	saved := newWeb(a.host, a.st.Folder, a.keyPath)
	if saved.st.Key != fingerprint(pub) || !bytes.Equal(saved.pub, pub) {
		t.Fatal("restart")
	}
	var exported []byte
	w := call(a, "/key/export", "", "", nil)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &exported) != nil || !bytes.Equal(exported, pub) {
		t.Fatal("export")
	}
	for _, bad := range [][]byte{nil, []byte("ssh-ed25519"), pub[:1248], make([]byte, pkSize), bytes.Repeat([]byte{0xff}, pkSize), append(bytes.Clone(pub), 0)} {
		if call(a, "/key/preview", "", "", bad).Code != 400 || !bytes.Equal(a.pub, pub) {
			t.Fatal("bad key imported")
		}
	}
	other, err := hpke.MLKEM768P256().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	next := other.PublicKey().Bytes()
	a.readBoard = func() ([]byte, error) { return next, nil }
	if call(a, "/key/device", "", "", nil).Code != 200 || a.st.Key != fingerprint(pub) {
		t.Fatal("device changed recipient")
	}
	if call(a, "/key/save", "", "", nil, tokenKey(fingerprint(next))).Code != 200 {
		t.Fatal("device import")
	}
	if call(saved, "/run", "encrypt", "x", nil).Code != 400 {
		t.Fatal("stale session")
	}
	if call(a, "/run", "encrypt", "x", nil, tokenKey(fingerprint(pub))).Code != 400 {
		t.Fatal("stale tab")
	}
	if call(a, "/key/remove", "", "", nil).Code != 200 {
		t.Fatal("remove")
	}
	if _, err := os.Stat(a.keyPath); !os.IsNotExist(err) {
		t.Fatal("key retained")
	}
	if call(a, "/run", "encrypt", "x", nil).Code != 400 {
		t.Fatal("removed key reused")
	}
}
func TestKeyDamageAndRecovery(t *testing.T) {
	a := appFixture(t)
	pub := a.pub
	if err := os.WriteFile(a.keyPath, append(bytes.Clone(pub), bytes.Repeat([]byte("0"), 64)...), 0600); err != nil {
		t.Fatal(err)
	}
	b := newWeb(a.host, a.st.Folder, a.keyPath)
	if b.st.KeyWarning == "" || b.st.Key != "" {
		t.Fatal("bad record accepted")
	}
	if call(a, "/run", "encrypt", "z", nil).Code != 400 {
		t.Fatal("unverified key")
	}
	confirm(t, a, pub)
	if w := call(a, "/run", "encrypt", "z", []byte("keep me")); w.Code != 200 {
		t.Fatal(w.Body)
	}
	cipher, err := os.ReadFile(a.lastPath)
	if err != nil {
		t.Fatal(err)
	}
	if call(a, "/key/remove", "", "", nil).Code != 200 {
		t.Fatal("remove")
	}
	if w := call(a, "/run", "decrypt", "z.omvpq", cipher); w.Code != 200 {
		t.Fatal(w.Body)
	}
	plain, err := os.ReadFile(a.lastPath)
	if err != nil || string(plain) != "keep me" {
		t.Fatal("cannot decrypt without public key")
	}
}
