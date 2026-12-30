package vault

import (
	"errors"
	"fmt"
	"sync"

	"github.com/zalando/go-keyring"
)

const serviceName = "rlog"

var ErrNotFound = errors.New("credential not found in OS vault")

type Store interface {
	Get(alias, user string) (string, error)
	Set(alias, user, secret string) error
	Delete(alias, user string) error
}

type KeyringStore struct{}

func accountKey(alias, user string) string {
	return fmt.Sprintf("%d:%s:%d:%s", len(alias), alias, len(user), user)
}

func (k KeyringStore) Get(alias, user string) (string, error) {
	secret, err := keyring.Get(serviceName, accountKey(alias, user))
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return secret, err
}

func (k KeyringStore) Set(alias, user, secret string) error {
	return keyring.Set(serviceName, accountKey(alias, user), secret)
}

func (k KeyringStore) Delete(alias, user string) error {
	err := keyring.Delete(serviceName, accountKey(alias, user))
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

type MemoryStore struct {
	mu   sync.Mutex
	data map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{data: make(map[string]string)}
}

func (m *MemoryStore) Get(alias, user string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[accountKey(alias, user)]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (m *MemoryStore) Set(alias, user, secret string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[accountKey(alias, user)] = secret
	return nil
}

func (m *MemoryStore) Delete(alias, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := accountKey(alias, user)
	if _, ok := m.data[k]; !ok {
		return ErrNotFound
	}
	delete(m.data, k)
	return nil
}
