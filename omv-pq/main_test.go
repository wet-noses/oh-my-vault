package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) hpke.PrivateKey {
	t.Helper()
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i)
	}
	pq, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	d := make([]byte, 32)
	d[31] = 7
	p, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	k, err := hpke.NewHybridPrivateKey(pq, p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
func TestFirmwareInterop(t *testing.T) {
	bin := os.Getenv("OMV_FIXTURE")
	if bin == "" {
		t.Skip("run tests/pq/run.sh")
	}
	pk := fixture(t).PublicKey()
	want := append([]byte(nil), pk.Bytes()...)
	var data []byte
	for i := 0; i < 5; i++ {
		key := make([]byte, 32)
		rand.Read(key)
		wrap, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), key)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, wrap...)
		want = append(want, key...)
	}
	cmd := exec.Command(bin)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, want) {
		t.Fatal("C and Go hybrid outputs differ")
	}
}
func TestStream(t *testing.T) {
	k := fixture(t)
	unlock := func(w []byte) ([]byte, error) {
		return hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), w)
	}
	for _, n := range []int{0, 1, blockSize - 1, blockSize, blockSize + 1, 2*blockSize + 7} {
		plain := make([]byte, n)
		rand.Read(plain)
		var buf, got bytes.Buffer
		if err := seal(&buf, bytes.NewReader(plain), int64(n), k.PublicKey().Bytes()); err != nil {
			t.Fatal(err)
		}
		enc := buf.Bytes()
		if err := unseal(&got, bytes.NewReader(enc), int64(len(enc)), unlock); err != nil || !bytes.Equal(plain, got.Bytes()) {
			t.Fatal(n, err)
		}
		reject := func(b []byte) {
			t.Helper()
			if unseal(io.Discard, bytes.NewReader(b), int64(len(b)), unlock) == nil {
				t.Fatal("accepted damaged stream", n)
			}
		}
		for _, at := range []int{0, 15, 16, 1104, 1216, headerSize, len(enc) - 1} {
			enc[at] ^= 1
			reject(enc)
			enc[at] ^= 1
		}
		reject(enc[:len(enc)-1])
		reject(append(enc, 0))
		if n > 2*blockSize {
			x := enc[headerSize:]
			for i := 0; i < blockSize+16; i++ {
				j := i + blockSize + 16
				x[i], x[j] = x[j], x[i]
			}
			reject(enc)
		}
	}
}
func TestOutput(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, "target")
	write := func(w io.Writer) error { _, err := w.Write([]byte("ok")); return err }
	if output(path, func(w io.Writer) error { write(w); return errors.New("bad tag") }) == nil {
		t.Fatal("unexpected success")
	}
	files, _ := os.ReadDir(d)
	if len(files) != 0 {
		t.Fatal("partial output")
	}
	if err := output(path, write); err != nil {
		t.Fatal(err)
	}
	if output(path, write) == nil {
		t.Fatal("overwritten")
	}
	race := filepath.Join(d, "race")
	if output(race, func(w io.Writer) error { return os.WriteFile(race, []byte("existing"), 0600) }) == nil {
		t.Fatal("race")
	}
	b, _ := os.ReadFile(race)
	if string(b) != "existing" {
		t.Fatal("overwrote concurrent file")
	}
}
