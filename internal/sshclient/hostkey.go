package sshclient

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var (
	plainHostKeyAlgos = []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSA,
	}
	certHostKeyAlgos = []string{
		ssh.CertAlgoED25519v01,
		ssh.CertAlgoECDSA256v01,
		ssh.CertAlgoECDSA384v01,
		ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoRSASHA512v01,
		ssh.CertAlgoRSASHA256v01,
		ssh.CertAlgoRSAv01,
	}
	rsaAlgos = []string{
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSA,
	}

	dummyKeyOnce sync.Once
	dummyPubKey  ssh.PublicKey
	dummyKeyErr  error
)

type ConfirmHostKeyFunc func(hostname string, fingerprint string) (bool, error)

type KnownHostProbe struct {
	PlainTypes []string
	HasCertCA  bool
	HasEntries bool
}

func getDummyPubKey() (ssh.PublicKey, error) {
	dummyKeyOnce.Do(func() {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			dummyKeyErr = err
			return
		}
		dummyPubKey, dummyKeyErr = ssh.NewPublicKey(pub)
	})
	return dummyPubKey, dummyKeyErr
}

func ProbeKnownHosts(knownHostsPath, hostname string, remote net.Addr) (KnownHostProbe, error) {
	var probe KnownHostProbe
	if knownHostsPath == "" {
		return probe, nil
	}
	if _, err := os.Stat(knownHostsPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return probe, nil
		}
		return probe, err
	}
	cb, err := knownhosts.New(knownHostsPath)
	if err != nil {
		return probe, err
	}
	dummy, err := getDummyPubKey()
	if err != nil {
		return probe, err
	}
	cbErr := cb(hostname, remote, dummy)
	if cbErr == nil {
		return probe, nil
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(cbErr, &keyErr) || len(keyErr.Want) == 0 {
		return probe, nil
	}

	seenPlain := make(map[string]bool)
	fileLines := make(map[string][]string)
	for _, want := range keyErr.Want {
		probe.HasEntries = true
		if isCertAuthorityLine(want.Filename, want.Line, fileLines) {
			probe.HasCertCA = true
			continue
		}
		kt := want.Key.Type()
		if !seenPlain[kt] {
			seenPlain[kt] = true
			probe.PlainTypes = append(probe.PlainTypes, kt)
		}
	}
	return probe, nil
}

func isCertAuthorityLine(filename string, lineNum int, cache map[string][]string) bool {
	if filename == "" || lineNum <= 0 {
		return false
	}
	lines, ok := cache[filename]
	if !ok {
		// #nosec G304 -- known_hosts path comes from operator config or ~/.ssh/known_hosts.
		f, err := os.Open(filename)
		if err != nil {
			cache[filename] = nil
			return false
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			lines = append(lines, scanner.Text())
		}
		_ = f.Close()
		cache[filename] = lines
	}
	if lineNum > len(lines) {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(lines[lineNum-1]), "@cert-authority")
}

func HostKeyAlgorithmsFromProbe(probe KnownHostProbe) []string {
	if !probe.HasEntries {
		return append([]string(nil), plainHostKeyAlgos...)
	}
	var algos []string
	seen := make(map[string]bool)
	add := func(a string) {
		if !seen[a] {
			seen[a] = true
			algos = append(algos, a)
		}
	}
	if probe.HasCertCA {
		for _, a := range certHostKeyAlgos {
			add(a)
		}
	}
	for _, kt := range probe.PlainTypes {
		if kt == ssh.KeyAlgoRSA {
			for _, a := range rsaAlgos {
				add(a)
			}
			continue
		}
		add(kt)
	}
	return algos
}

func ExcludeKeyTypeAlgos(algos []string, keyType string) []string {
	drop := map[string]bool{keyType: true}
	if keyType == ssh.KeyAlgoRSA || keyType == ssh.KeyAlgoRSASHA256 || keyType == ssh.KeyAlgoRSASHA512 {
		for _, a := range rsaAlgos {
			drop[a] = true
		}
	}
	out := make([]string, 0, len(algos))
	for _, a := range algos {
		if !drop[a] {
			out = append(out, a)
		}
	}
	return out
}

func IsHostKeyAlgoMismatch(err error) bool {
	var algErr *ssh.AlgorithmNegotiationError
	return errors.As(err, &algErr) && algErr.What == "host key"
}

type hostKeyMismatchError struct {
	keyType     string
	fingerprint string
	expectedFP  string
}

func (e *hostKeyMismatchError) Error() string {
	return fmt.Sprintf("host key fingerprint mismatch: got %s, expected %s", e.fingerprint, e.expectedFP)
}

func IsFingerprintMismatch(err error) (keyType string, ok bool) {
	var me *hostKeyMismatchError
	if errors.As(err, &me) {
		return me.keyType, true
	}
	return "", false
}

func TrustOnFirstUseCallback(knownHostsPath, expectedFP string, confirmFn ConfirmHostKeyFunc, persist bool) (ssh.HostKeyCallback, error) {
	var existingCB ssh.HostKeyCallback
	if knownHostsPath != "" {
		if _, err := os.Stat(knownHostsPath); err == nil {
			existingCB, err = knownhosts.New(knownHostsPath)
			if err != nil {
				return nil, fmt.Errorf("load known_hosts: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat known_hosts: %w", err)
		}
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		actualFP := ssh.FingerprintSHA256(key)
		if existingCB != nil {
			cbErr := existingCB(hostname, remote, key)
			if cbErr == nil {
				if expectedFP != "" && actualFP != expectedFP {
					return &hostKeyMismatchError{keyType: key.Type(), fingerprint: actualFP, expectedFP: expectedFP}
				}
				return nil
			}
			var keyErr *knownhosts.KeyError
			if !errors.As(cbErr, &keyErr) {
				return cbErr
			}
			if len(keyErr.Want) > 0 {
				return errors.New("remote host key CHANGED and does not match known_hosts; aborting")
			}
		} else {
			if _, isCert := key.(*ssh.Certificate); isCert {
				return errors.New("unexpected host certificate without matching @cert-authority in known_hosts")
			}
		}
		if expectedFP != "" {
			if actualFP != expectedFP {
				return &hostKeyMismatchError{keyType: key.Type(), fingerprint: actualFP, expectedFP: expectedFP}
			}
		} else {
			if confirmFn == nil {
				return errors.New("unknown host key and no interactive confirmation callback available")
			}
			ok, err := confirmFn(hostname, actualFP)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("host key not trusted by user")
			}
		}
		if !persist || knownHostsPath == "" {
			return nil
		}
		return appendKnownHostLine(knownHostsPath, hostname, key)
	}, nil
}

func appendKnownHostLine(knownHostsPath, hostname string, key ssh.PublicKey) error {
	if err := os.MkdirAll(filepath.Dir(knownHostsPath), 0o700); err != nil {
		return fmt.Errorf("create known_hosts directory: %w", err)
	}
	line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
	needsNewline := false
	// #nosec G304 -- operator known_hosts path.
	if existingBytes, readErr := os.ReadFile(knownHostsPath); readErr == nil && len(existingBytes) > 0 && existingBytes[len(existingBytes)-1] != '\n' {
		needsNewline = true
	}
	// #nosec G304 -- operator known_hosts path.
	f, err := os.OpenFile(knownHostsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open known_hosts: %w", err)
	}
	defer func() { _ = f.Close() }()
	if needsNewline {
		if _, err = fmt.Fprintln(f); err != nil {
			return fmt.Errorf("append known_hosts newline: %w", err)
		}
	}
	if _, err = fmt.Fprintln(f, line); err != nil {
		return fmt.Errorf("append known_hosts: %w", err)
	}
	return nil
}
