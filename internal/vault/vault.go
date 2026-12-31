package vault

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/zalando/go-keyring"
)

const (
	serviceName = "rlog"
	probeKey    = "__rlog_probe__"
)

type SecretKind string

const (
	KindPassword   SecretKind = "password"
	KindSSHKey     SecretKind = "sshkey"
	KindPassphrase SecretKind = "passphrase"
)

var ErrNotFound = errors.New("credential not found in OS vault")

type Store interface {
	Get(alias, user string) (string, error)
	Set(alias, user, secret string) error
	Delete(alias, user string) error
	GetKind(alias, user string, kind SecretKind) (string, error)
	SetKind(alias, user string, kind SecretKind, secret string) error
	DeleteKind(alias, user string, kind SecretKind) error
	Available() error
}

func AvailableCtx(ctx context.Context, store Store) error {
	if store == nil {
		return errors.New("OS vault is not configured")
	}
	if ctx == nil {
		return store.Available()
	}
	done := make(chan error, 1)
	go func() {
		done <- store.Available()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func GetKindCtx(ctx context.Context, store Store, alias, user string, kind SecretKind) (string, error) {
	if store == nil {
		return "", errors.New("OS vault is not configured")
	}
	if ctx == nil {
		return store.GetKind(alias, user, kind)
	}
	type result struct {
		val string
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := store.GetKind(alias, user, kind)
		done <- result{val: v, err: err}
	}()
	select {
	case res := <-done:
		return res.val, res.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

type KeyringStore struct{}

func accountKey(alias, user string) string {
	return fmt.Sprintf("%d:%s:%d:%s", len(alias), alias, len(user), user)
}

func kindAccountKey(alias, user string, kind SecretKind) string {
	base := accountKey(alias, user)
	switch kind {
	case KindSSHKey:
		return "sshkey:" + base
	case KindPassphrase:
		return "passphrase:" + base
	default:
		return base
	}
}

func (k KeyringStore) Available() error {
	_, err := keyring.Get(serviceName, probeKey)
	if err == nil || errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

func (k KeyringStore) Get(alias, user string) (string, error) {
	return k.GetKind(alias, user, KindPassword)
}

func (k KeyringStore) Set(alias, user, secret string) error {
	return k.SetKind(alias, user, KindPassword, secret)
}

func (k KeyringStore) Delete(alias, user string) error {
	return k.DeleteKind(alias, user, KindPassword)
}

func (k KeyringStore) GetKind(alias, user string, kind SecretKind) (string, error) {
	secret, err := keyring.Get(serviceName, kindAccountKey(alias, user, kind))
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return secret, err
}

func (k KeyringStore) SetKind(alias, user string, kind SecretKind, secret string) error {
	return keyring.Set(serviceName, kindAccountKey(alias, user, kind), secret)
}

func (k KeyringStore) DeleteKind(alias, user string, kind SecretKind) error {
	err := keyring.Delete(serviceName, kindAccountKey(alias, user, kind))
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

type MemoryStore struct {
	mu           sync.Mutex
	data         map[string]string
	AvailableErr error
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{data: make(map[string]string)}
}

func (m *MemoryStore) Available() error {
	return m.AvailableErr
}

func (m *MemoryStore) Get(alias, user string) (string, error) {
	return m.GetKind(alias, user, KindPassword)
}

func (m *MemoryStore) Set(alias, user, secret string) error {
	return m.SetKind(alias, user, KindPassword, secret)
}

func (m *MemoryStore) Delete(alias, user string) error {
	return m.DeleteKind(alias, user, KindPassword)
}

func (m *MemoryStore) GetKind(alias, user string, kind SecretKind) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[kindAccountKey(alias, user, kind)]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (m *MemoryStore) SetKind(alias, user string, kind SecretKind, secret string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[kindAccountKey(alias, user, kind)] = secret
	return nil
}

func (m *MemoryStore) DeleteKind(alias, user string, kind SecretKind) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := kindAccountKey(alias, user, kind)
	if _, ok := m.data[k]; !ok {
		return ErrNotFound
	}
	delete(m.data, k)
	return nil
}
