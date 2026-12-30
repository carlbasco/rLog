package sshclient

import (
	"bytes"
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"rlog/internal/config"
	"rlog/internal/vault"
)

func TestReadLimited(t *testing.T) {
	in := bytes.NewBufferString("0123456789")
	got, truncated, err := readLimited(in, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !truncated {
		t.Fatalf("expected truncated=true")
	}
	if got != "01234" {
		t.Errorf("got %q, want %q", got, "01234")
	}

	in2 := bytes.NewBufferString("0123")
	got2, truncated2, err := readLimited(in2, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if truncated2 {
		t.Fatalf("expected truncated=false")
	}
	if got2 != "0123" {
		t.Errorf("got %q, want %q", got2, "0123")
	}

	// maxBytes == math.MaxInt64 must not overflow to negative.
	got3, truncated3, err := readLimited(strings.NewReader("abc"), math.MaxInt64)
	if err != nil || truncated3 || got3 != "abc" {
		t.Errorf("MaxInt64 readLimited got (%q, %v, %v), want (abc, false, nil)", got3, truncated3, err)
	}
}

func TestReadLimitedAndDrain(t *testing.T) {
	large := strings.Repeat("e", 20000)
	got := readLimitedAndDrain(strings.NewReader(large), 128)
	if len(got) != 128 {
		t.Errorf("got len=%d, want 128", len(got))
	}
}

func TestNativeRunnerErrorHidesPaths(t *testing.T) {
	nr := &NativeRunner{ConnectTimeout: 1 * time.Second}
	_, err := nr.Run(context.Background(), config.HostConfig{
		Hostname:   "127.0.0.1",
		Port:       22,
		User:       "logreader",
		KnownHosts: "/super/secret/known_hosts",
	}, "echo hi", 1024)
	if err == nil {
		t.Fatal("expected error for missing known_hosts")
	}
	pub, ok := PublicMessage(err)
	if !ok {
		t.Fatalf("expected ClientError, got %T: %v", err, err)
	}
	if strings.Contains(pub, "/super/secret/known_hosts") {
		t.Errorf("PublicMessage leaked known_hosts path: %q", pub)
	}
}

func TestBuildAuthMethodsWithVault(t *testing.T) {
	store := vault.NewMemoryStore()
	if err := store.Set("prod", "logreader", "vault-secret-pw"); err != nil {
		t.Fatalf("store.Set: %v", err)
	}
	host := config.HostConfig{
		Alias:      "prod",
		User:       "logreader",
		UseKeyring: true,
	}
	methods, _, err := buildAuthMethods(host, time.Second, store)
	if err != nil {
		t.Fatalf("buildAuthMethods failed: %v", err)
	}
	if len(methods) != 2 {
		t.Fatalf("expected 2 auth methods (password + keyboard-interactive), got %d", len(methods))
	}

	// Missing credential must return sanitized ClientError.
	missingHost := config.HostConfig{
		Alias:      "missing",
		User:       "logreader",
		UseKeyring: true,
	}
	if _, _, err = buildAuthMethods(missingHost, time.Second, store); err == nil {
		t.Fatal("expected error for missing vault credential")
	} else if pub, ok := PublicMessage(err); !ok || pub != "OS vault credential could not be loaded (run \"rlog add --auth vault\")" {
		t.Fatalf("unexpected error: %v", err)
	}
}
