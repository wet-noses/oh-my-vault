package main

import (
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

var errPublic = errors.New("Нужен открытый ключ OMV PQ (.pub, 1249 байт). Ключи GnuPG и SSH не подходят.")
var errStale = errors.New("Ключ изменился. Обновите страницу и проверьте отпечаток.")

const damagedKey = "Сохранённый ключ не прошёл проверку. Добавьте его заново."

func fingerprint(pub []byte) string {
	digest := sha256.Sum256(pub)
	return hex.EncodeToString(digest[:])
}
func validatePublic(pub []byte) error {
	if len(pub) != pkSize {
		return errPublic
	}
	_, err := hpke.MLKEM768P256().NewPublicKey(pub)
	if err != nil {
		return errPublic
	}
	return nil
}

// Store the public key and its checksum as one file. The checksum catches
// accidental damage. Authenticity is established by checking the fingerprint.
func readRecipient(path string) ([]byte, string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, pkSize+65))
	if err != nil || len(b) != pkSize+64 {
		return nil, "", errPublic
	}
	pub := b[:pkSize:pkSize]
	digest := fingerprint(pub)
	if digest != string(b[pkSize:]) || validatePublic(pub) != nil {
		return nil, "", errPublic
	}
	return pub, digest, nil
}

func saveRecipient(path string, pub []byte) error {
	if err := validatePublic(pub); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".recipient-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(pub); err != nil {
		return err
	}
	if _, err = f.WriteString(fingerprint(pub)); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (a *webApp) refreshKey() {
	pub, id, err := readRecipient(a.keyPath)
	a.st.KeyWarning = ""
	if err != nil {
		a.st.KeyWarning = damagedKey
	}
	a.pub = pub
	a.st.Key = id
}

// Validate and preview first. Never switch recipients on upload, USB
// connection or a failed confirmation. Only public APDU 2 is allowed here.
func (a *webApp) previewKey(w http.ResponseWriter, r *http.Request) {
	device := r.URL.Path == "/key/device"
	if !device && (r.ContentLength != pkSize || r.Header.Get("Content-Type") != "application/octet-stream") {
		problem(w, errPublic.Error())
		return
	}
	a.mu.Lock()
	if a.st.Stage != "idle" {
		a.mu.Unlock()
		problem(w, "Дождитесь завершения операции.")
		return
	}
	a.st.Stage = "preview"
	a.pending = nil
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.st.Stage = "idle"; a.mu.Unlock() }()
	var pub []byte
	var err error
	if device {
		pub, err = a.readBoard()
	} else {
		pub, err = io.ReadAll(io.LimitReader(r.Body, pkSize+1))
	}
	if err != nil {
		problem(w, explain(err))
		return
	}
	if err = validatePublic(pub); err != nil {
		problem(w, err.Error())
		return
	}
	a.mu.Lock()
	a.pending = pub
	a.mu.Unlock()
	answer(w, fingerprint(pub))
}

// Called under mu while idle. The UI supplies both the current fingerprint
// and the previewed one, so another tab can't silently change the target.
func (a *webApp) changeKey(w http.ResponseWriter, r *http.Request) {
	a.refreshKey()
	if r.Header.Get("X-OMV-Current") != a.st.Key {
		problem(w, errStale.Error())
		return
	}
	switch r.URL.Path {
	case "/key/export":
		if len(a.pub) == 0 {
			problem(w, "Сначала добавьте ключ.")
			return
		}
		answer(w, a.pub)
		return
	case "/key/save":
		if len(a.pending) != pkSize || r.Header.Get("X-OMV-Key") != fingerprint(a.pending) {
			problem(w, "Проверьте ключ ещё раз перед подтверждением.")
			return
		}
		if err := saveRecipient(a.keyPath, a.pending); err != nil {
			problem(w, "Не удалось записать ключ. Проверьте права на папку настроек.")
			return
		}
		a.st.Key = fingerprint(a.pending)
		a.pub = a.pending
	case "/key/remove":
		if a.st.Key == "" {
			problem(w, errStale.Error())
			return
		}
		if err := os.Remove(a.keyPath); err != nil {
			problem(w, "Не удалось удалить ключ из настроек.")
			return
		}
		a.st.Key = ""
		a.pub = nil
	}
	a.st.KeyWarning = ""
	a.pending = nil
	answer(w, a.st.Key)
}
