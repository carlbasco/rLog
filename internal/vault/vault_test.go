package vault

import (
	"errors"
	"testing"
)

func TestMemoryStoreCRUD(t *testing.T) {
	s := NewMemoryStore()

	if err := s.Available(); err != nil {
		t.Fatalf("expected Available() == nil, got %v", err)
	}
	s.AvailableErr = errors.New("no dbus")
	if err := s.Available(); err == nil {
		t.Fatal("expected Available() error")
	}
	s.AvailableErr = nil

	if _, err := s.Get("prod", "logreader"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := s.Set("prod", "logreader", "s3cr3t"); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	got, err := s.Get("prod", "logreader")
	if err != nil || got != "s3cr3t" {
		t.Fatalf("Get = (%q, %v), want (s3cr3t, nil)", got, err)
	}
	if _, err := s.Get("prod", "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for different user, got %v", err)
	}
	if err := s.Delete("prod", "logreader"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := s.Get("prod", "logreader"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestSecretKindsIsolated(t *testing.T) {
	s := NewMemoryStore()
	if err := s.SetKind("prod", "logreader", KindPassword, "pw"); err != nil {
		t.Fatalf("SetKind password: %v", err)
	}
	if err := s.SetKind("prod", "logreader", KindSSHKey, "pem-data"); err != nil {
		t.Fatalf("SetKind sshkey: %v", err)
	}
	if err := s.SetKind("prod", "logreader", KindPassphrase, "phrase"); err != nil {
		t.Fatalf("SetKind passphrase: %v", err)
	}

	if got, err := s.Get("prod", "logreader"); err != nil || got != "pw" {
		t.Errorf("Get password = (%q, %v), want (pw, nil)", got, err)
	}
	if got, err := s.GetKind("prod", "logreader", KindSSHKey); err != nil || got != "pem-data" {
		t.Errorf("GetKind sshkey = (%q, %v), want (pem-data, nil)", got, err)
	}
	if got, err := s.GetKind("prod", "logreader", KindPassphrase); err != nil || got != "phrase" {
		t.Errorf("GetKind passphrase = (%q, %v), want (phrase, nil)", got, err)
	}

	if err := s.DeleteKind("prod", "logreader", KindSSHKey); err != nil {
		t.Fatalf("DeleteKind sshkey: %v", err)
	}
	if _, err := s.GetKind("prod", "logreader", KindSSHKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound after deleting sshkey, got %v", err)
	}
	if got, err := s.Get("prod", "logreader"); err != nil || got != "pw" {
		t.Errorf("password should remain after deleting sshkey, got (%q, %v)", got, err)
	}
}

func TestAccountKeyNoDelimiterCollision(t *testing.T) {
	s := NewMemoryStore()
	if err := s.Set("prod:web", "reader", "pw1"); err != nil {
		t.Fatalf("Set 1: %v", err)
	}
	if err := s.Set("prod", "web:reader", "pw2"); err != nil {
		t.Fatalf("Set 2: %v", err)
	}
	got1, err := s.Get("prod:web", "reader")
	if err != nil || got1 != "pw1" {
		t.Errorf("got (%q, %v), want (pw1, nil)", got1, err)
	}
	got2, err := s.Get("prod", "web:reader")
	if err != nil || got2 != "pw2" {
		t.Errorf("got (%q, %v), want (pw2, nil)", got2, err)
	}
}
