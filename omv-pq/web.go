package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// Desktop packages set webMode at link time. CLI builds retain the original commands.
var webMode string
var errDeviceAccess = errors.New("Нет доступа к WebCCID. Проверьте права на устройство и подключите плату заново.")

//go:embed web/index.html web/app.css web/app.js web/mark.svg
var site embed.FS

type state struct {
	Stage      string `json:"stage"`
	Folder     string `json:"folder"`
	Key        string `json:"key"`
	KeyWarning string `json:"keyWarning"`
	Device     bool   `json:"device"`
	Done       int64  `json:"done"`
	Total      int64  `json:"total"`
}
type webApp struct {
	mu           sync.Mutex
	host, token  string
	st           state
	pub, pending []byte
	keyPath      string
	readBoard    func() ([]byte, error)
	unlock       func([]byte) ([]byte, error)
	choose       func() string
	detect       func() bool
	reveal       func(string)
	stop         func()
	lastPath     string
	canceled     atomic.Bool
	seen         atomic.Int64
}

func newWeb(host, folder, keyPath string) *webApp {
	var secret [32]byte
	rand.Read(secret[:])
	a := &webApp{host: host, token: hex.EncodeToString(secret[:]), keyPath: keyPath, readBoard: func() ([]byte, error) { return board(2, nil) },
		st:     state{Folder: folder, Stage: "idle"},
		detect: deviceConnected, choose: chooseFolder, reveal: showFile, unlock: func(w []byte) ([]byte, error) { return board(3, w) }}
	a.seen.Store(time.Now().Unix())
	a.refreshKey()
	return a
}
func answer(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(data)
}
func problem(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.Error(w, msg, http.StatusBadRequest)
}
func (a *webApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.Host != a.host {
		http.Error(w, "Forbidden", 403)
		return
	}
	if r.Method == "GET" {
		file, typ := "", ""
		switch r.URL.Path {
		case "/":
			file, typ = "index.html", "text/html; charset=utf-8"
		case "/app.js":
			file, typ = "app.js", "text/javascript; charset=utf-8"
		case "/app.css":
			file, typ = "app.css", "text/css; charset=utf-8"
		case "/mark.svg":
			file, typ = "mark.svg", "image/svg+xml"
		default:
			http.NotFound(w, r)
			return
		}
		b, _ := site.ReadFile("web/" + file)
		h.Set("Content-Type", typ)
		w.Write(b)
		return
	}
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+a.host ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("X-OMV-Session")), []byte(a.token)) != 1 {
		http.Error(w, "Forbidden", 403)
		return
	}
	a.seen.Store(time.Now().Unix())
	if r.URL.Path != "/run" && r.URL.Path != "/key/preview" && r.ContentLength != 0 {
		problem(w, "Недопустимый запрос")
		return
	}
	if r.URL.Path == "/key/preview" || r.URL.Path == "/key/device" {
		a.previewKey(w, r)
		return
	}
	if r.URL.Path == "/state" {
		a.mu.Lock()
		s := a.st
		a.mu.Unlock()
		s.Device = a.detect()
		answer(w, s)
		return
	}
	a.mu.Lock()
	if r.URL.Path == "/cancel" {
		if a.st.Stage == "working" || a.st.Stage == "pin" {
			a.canceled.Store(true)
		}
		a.mu.Unlock()
		answer(w, true)
		return
	}
	if a.st.Stage != "idle" {
		a.mu.Unlock()
		problem(w, "Дождитесь завершения предыдущей операции.")
		return
	}
	switch r.URL.Path {
	case "/key/save", "/key/remove", "/key/export":
		defer a.mu.Unlock()
		a.changeKey(w, r)
	case "/quit":
		a.st.Stage = "quit"
		a.mu.Unlock()
		answer(w, true)
		time.AfterFunc(300*time.Millisecond, a.stop)
	case "/show":
		path := a.lastPath
		a.mu.Unlock()
		if path == "" {
			problem(w, "Нет готового файла.")
			return
		}
		a.reveal(path)
		answer(w, true)
	case "/folder":
		a.st.Stage = "folder"
		a.mu.Unlock()
		next := a.choose()
		a.mu.Lock()
		if filepath.IsAbs(next) {
			a.st.Folder = next
		}
		s := a.st.Folder
		a.st.Stage = "idle"
		a.mu.Unlock()
		answer(w, s)
	case "/run":
		if r.Header.Get("X-OMV-Mode") == "encrypt" {
			a.refreshKey()
			if a.st.Key == "" {
				a.mu.Unlock()
				problem(w, "Сначала добавьте открытый ключ OMV PQ.")
				return
			}
			if r.Header.Get("X-OMV-Key") != a.st.Key {
				a.mu.Unlock()
				problem(w, errStale.Error())
				return
			}
		}
		dir := a.st.Folder
		a.st.Stage = "working"
		a.st.Total = r.ContentLength
		a.st.Done = 0
		a.canceled.Store(false)
		a.mu.Unlock()
		defer func() { a.mu.Lock(); a.st.Stage = "idle"; a.seen.Store(time.Now().Unix()); a.mu.Unlock() }()
		a.transform(w, r, dir)
	default:
		a.mu.Unlock()
		http.NotFound(w, r)
	}
}

func fileName(raw string, enc bool) (string, error) {
	name, err := url.PathUnescape(raw)
	if err != nil || !utf8.ValidString(name) || name == "" || strings.ContainsAny(name, "/\\:") || name == "." || name == ".." || strings.IndexFunc(name, func(c rune) bool { return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) }) != -1 {
		return "", errors.New("Измените имя файла и выберите его заново.")
	}
	if enc {
		name += ".omvpq"
	} else if strings.HasSuffix(strings.ToLower(name), ".omvpq") {
		name = name[:len(name)-6]
		if name == "" || name == "." || name == ".." {
			name = "Расшифровано"
		}
	} else {
		name += ".decrypted"
	}
	if strings.HasPrefix(name, ".") {
		name = "_" + name
	}
	if (runtime.GOOS == "windows" && strings.ContainsAny(name, `<>|"*?`)) || !filepath.IsLocal(name) || strings.TrimRight(name, ". ") != name {
		return "", errors.New("Недопустимое имя файла.")
	}
	if len(name) > 255 {
		return "", errors.New("Сократите имя файла.")
	}
	return name, nil
}
func freeName(dir, name string) (string, error) {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 0; i <= 999; i++ {
		f := name
		if i > 0 {
			f = fmt.Sprintf("%s (%d)%s", base, i, ext)
		}
		p := filepath.Join(dir, f)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return p, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", errors.New("Нет свободного имени. Выберите другую папку.")
}

var stopped = errors.New("Операция отменена. Исходный файл сохранён.")

type tracker struct {
	src io.Reader
	app *webApp
}

func (t tracker) Read(p []byte) (int, error) {
	if t.app.canceled.Load() {
		return 0, stopped
	}
	n, e := t.src.Read(p)
	t.app.mu.Lock()
	t.app.st.Done += int64(n)
	t.app.mu.Unlock()
	return n, e
}
func (a *webApp) transform(w http.ResponseWriter, r *http.Request, dir string) {
	mode := r.Header.Get("X-OMV-Mode")
	enc := mode == "encrypt"
	if (!enc && mode != "decrypt") || r.ContentLength < 0 || r.Header.Get("Content-Type") != "application/octet-stream" {
		problem(w, "Проверьте размер и формат файла.")
		return
	}
	name, err := fileName(r.Header.Get("X-OMV-Name"), enc)
	if err != nil {
		problem(w, err.Error())
		return
	}
	path, err := freeName(dir, name)
	if err != nil {
		problem(w, "Не удалось выбрать имя файла. Проверьте папку сохранения.")
		return
	}
	input := tracker{r.Body, a}
	err = output(path, func(dst io.Writer) error {
		var e error
		if enc {
			e = seal(dst, input, r.ContentLength, a.pub)
		} else {
			e = unseal(dst, input, r.ContentLength, func(wrap []byte) ([]byte, error) {
				if a.canceled.Load() || r.Context().Err() != nil {
					return nil, stopped
				}
				a.mu.Lock()
				a.st.Stage = "pin"
				a.mu.Unlock()
				key, err := a.unlock(wrap)
				a.mu.Lock()
				a.st.Stage = "working"
				a.mu.Unlock()
				return key, err
			})
		}
		if a.canceled.Load() || r.Context().Err() != nil {
			return stopped
		}
		if e == nil {
			a.mu.Lock()
			a.st.Stage = "saving"
			a.mu.Unlock()
		}
		return e
	})
	if err != nil {
		problem(w, explain(err))
		return
	}
	a.mu.Lock()
	a.lastPath = path
	a.mu.Unlock()
	answer(w, map[string]string{"name": filepath.Base(path), "folder": dir})
}
func explain(err error) string {
	switch {
	case errors.Is(err, invalid):
		return "Не удалось проверить файл. Нужен неповреждённый файл OMV PQ."
	case errors.Is(err, errDeviceAccess):
		return errDeviceAccess.Error()
	case errors.Is(err, os.ErrPermission):
		return "Нет доступа к папке. Разрешите запись или выберите другую папку."
	case strings.Contains(err.Error(), "no space left"):
		return "На диске закончилось место. Выберите другую папку."
	case strings.Contains(err.Error(), "LIBUSB_ERROR"):
		return "Подключите одну плату Oh My Vault по USB и закройте другие программы, работающие с ней."
	case strings.Contains(err.Error(), "63C"):
		return "PIN не принят. Проверьте пользовательский PIN OpenPGP. Число попыток ограничено."
	case strings.Contains(err.Error(), "6983"):
		return "PIN OpenPGP заблокирован. Не повторяйте попытку."
	case strings.Contains(err.Error(), "6400"):
		return "Плата не смогла открыть файл. Проверьте ключ и целостность файла."
	case strings.Contains(err.Error(), "USB "):
		return "Связь с платой прервалась. Проверьте USB и состояние платы."
	}
	return err.Error()
}

func launchWeb() {
	config, err := os.UserConfigDir()
	if err != nil {
		alert("Не удалось открыть папку настроек пользователя.")
		return
	}
	keyPath := filepath.Join(config, "OhMyVault", "recipient-v1")
	home, err := os.UserHomeDir()
	if err != nil {
		alert(err.Error())
		return
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		alert("Не удалось запустить локальный сервер. " + err.Error())
		return
	}
	defer ln.Close()
	a := newWeb(ln.Addr().String(), downloadFolder(home), keyPath)
	srv := &http.Server{Handler: a, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	a.stop = func() { srv.Close() }
	go func() {
		_ = srv.Serve(ln)
		quitUI()
	}()
	go func() {
		for range time.Tick(time.Minute) {
			a.mu.Lock()
			idle := a.st.Stage == "idle" && time.Now().Unix()-a.seen.Load() > 1800
			a.mu.Unlock()
			if idle {
				a.stop()
				return
			}
		}
	}()
	runUI("http://" + a.host + "/#" + a.token)
}
