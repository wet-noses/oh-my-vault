package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	magic      = "OMVPQ001"
	info       = "OMV/PQ/file/v1"
	pkSize     = 1249
	wrapSize   = 1201
	headerSize = 16 + wrapSize
	blockSize  = 1 << 20
)

var invalid = errors.New("повреждённый или несовместимый файл OMV PQ")

// A single random file key per stream. Authenticate the full header on every
// record and encode the record index in the nonce. Even empty files have a tag.
func stream(dst io.Writer, src io.Reader, header, key []byte, encrypt bool) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	left := binary.BigEndian.Uint64(header[8:16])
	aad := sha256.Sum256(header)
	buf := make([]byte, blockSize+g.Overhead())
	defer clear(buf)
	var nonce [12]byte
	for i := uint64(0); ; i++ {
		binary.BigEndian.PutUint64(nonce[4:], i)
		n := int(min(left, uint64(blockSize)))
		read := n
		if !encrypt {
			read += g.Overhead()
		}
		if _, err = io.ReadFull(src, buf[:read]); err != nil {
			return invalid
		}
		var data []byte
		if encrypt {
			data = g.Seal(buf[:0], nonce[:], buf[:n], aad[:])
		} else {
			data, err = g.Open(buf[:0], nonce[:], buf[:read], aad[:])
			if err != nil {
				return invalid
			}
		}
		if _, err = dst.Write(data); err != nil {
			return err
		}
		left -= uint64(n)
		if left == 0 {
			break
		}
	}
	if n, err := src.Read(buf[:1]); n != 0 || err != io.EOF {
		return invalid
	}
	return nil
}

func seal(dst io.Writer, src io.Reader, size int64, pub []byte) error {
	pk, err := hpke.MLKEM768P256().NewPublicKey(pub)
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	defer clear(key)
	rand.Read(key)
	wrap, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), key)
	if err != nil {
		return err
	}
	if len(wrap) != wrapSize {
		return invalid
	}
	h := append(binary.BigEndian.AppendUint64([]byte(magic), uint64(size)), wrap...)
	if _, err = dst.Write(h); err != nil {
		return err
	}
	return stream(dst, src, h, key, true)
}

func unseal(dst io.Writer, src io.Reader, size int64, unlock func([]byte) ([]byte, error)) error {
	h := make([]byte, headerSize)
	if _, err := io.ReadFull(src, h); err != nil || !bytes.Equal(h[:8], []byte(magic)) {
		return invalid
	}
	n := binary.BigEndian.Uint64(h[8:16])
	if n > uint64(size) || uint64(size) != headerSize+n+16*max(1, (n+blockSize-1)/blockSize) {
		return invalid
	}
	key, err := unlock(h[16:])
	defer clear(key)
	if err != nil {
		return err
	}
	if len(key) != 32 {
		return invalid
	}
	return stream(dst, src, h, key, false)
}

// Publish only after all tags and the expected length have been verified.
// RENAME_EXCL works on volumes without hard links, including exFAT on macOS.
func output(path string, write func(io.Writer) error) error {
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("выбери свободное имя выходного файла")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".omv-pq-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err = write(tmp); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return publish(tmp.Name(), path)
}

func run(args []string) error {
	if len(args) == 2 && (args[0] == "init" || args[0] == "public") {
		return output(args[1], func(w io.Writer) error {
			op := byte(2)
			if args[0] == "init" {
				op = 1
				fmt.Fprintln(os.Stderr, "Тестовая инициализация закроет экспорт P-256 через Vault. Подтверди на плате PIN администратора OpenPGP.")
			} else {
				fmt.Fprintln(os.Stderr, "Введи PIN OpenPGP на плате.")
			}
			pub, err := board(op, nil)
			if err != nil {
				return err
			}
			if _, err = hpke.MLKEM768P256().NewPublicKey(pub); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "SHA-256 %x\n", sha256.Sum256(pub))
			_, err = w.Write(pub)
			return err
		})
	}
	enc := len(args) == 4 && args[0] == "encrypt"
	if !enc && !(len(args) == 3 && args[0] == "decrypt") {
		return errors.New("omv-pq init KEY.pub | public KEY.pub | encrypt KEY.pub INPUT OUTPUT | decrypt INPUT OUTPUT")
	}
	src, err := os.Open(args[len(args)-2])
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("нужен обычный файл")
	}
	return output(args[len(args)-1], func(w io.Writer) error {
		if enc {
			f, err := os.Open(args[1])
			if err != nil {
				return err
			}
			defer f.Close()
			pk, err := io.ReadAll(io.LimitReader(f, pkSize+1))
			if err != nil || len(pk) != pkSize {
				return errors.New("неверный открытый ключ OMV PQ")
			}
			fmt.Fprintf(os.Stderr, "SHA-256 %x\n", sha256.Sum256(pk))
			return seal(w, src, st.Size(), pk)
		}
		return unseal(w, src, st.Size(), func(wrap []byte) ([]byte, error) {
			fmt.Fprintln(os.Stderr, "Введи PIN OpenPGP на плате.")
			return board(3, wrap)
		})
	})
}
func main() {
	if webMode == "app" {
		launchWeb()
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
