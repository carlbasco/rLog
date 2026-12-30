package vault

import (
	"errors"
	"testing"
)

func TestMemoryStoreCRUD(t *testing.T) {
	s := NewMemoryStore()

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
