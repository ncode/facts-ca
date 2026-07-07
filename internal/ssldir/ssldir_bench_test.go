package ssldir

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkLoadOrCreateKey(b *testing.B) {
	b.Run("fresh", func(b *testing.B) {
		dir := b.TempDir()
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			ssl := New(dir, fmt.Sprintf("node-%d", i))
			i++
			key, err := ssl.LoadOrCreateKey(2048)
			if err != nil {
				b.Fatal(err)
			}
			if key.N.Sign() == 0 {
				b.Fatal("empty key")
			}
		}
	})
	b.Run("reuse", func(b *testing.B) {
		ssl := New(b.TempDir(), "node")
		if _, err := ssl.LoadOrCreateKey(2048); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			key, err := ssl.LoadOrCreateKey(2048)
			if err != nil {
				b.Fatal(err)
			}
			if key.N.Sign() == 0 {
				b.Fatal("empty key")
			}
		}
	})
}

func BenchmarkDiscoverCertname(b *testing.B) {
	dir := b.TempDir()
	certs := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certs, 0o755); err != nil {
		b.Fatal(err)
	}
	for i := range 100 {
		if err := os.WriteFile(filepath.Join(certs, fmt.Sprintf("node-%03d.txt", i)), []byte("x"), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(certs, "node.example.pem"), []byte("cert"), 0o644); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if got := DiscoverCertname(dir); got != "node.example" {
			b.Fatalf("DiscoverCertname = %q", got)
		}
	}
}
