package githubdiscovery

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"

	"github.com/zasp-ai/zasp-sec/services/platform/runtimesecret"
)

const (
	ClientSecretReference = "ref:github/client-secret"
	PrivateKeyReference   = "ref:github/app-private-key"
)

// ValidCredentialFileSetting permits an optional path for the named discovery
// credential only.
func ValidCredentialFileSetting(path, reference, discoveryReference string) bool {
	return path == "" || reference == discoveryReference && runtimesecret.ValidFilePath(path)
}

func ReadCredentialFile(ctx context.Context, reference, path string) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || (reference != ClientSecretReference && reference != PrivateKeyReference) {
		return nil, ErrInvalid
	}
	value, err := runtimesecret.ReadProjectedPrivateFile(path, 16384)
	if err != nil {
		return nil, ErrInvalid
	}
	switch reference {
	case ClientSecretReference:
		value = bytes.TrimSuffix(value, []byte("\n"))
		if len(value) >= 8 && bytes.IndexFunc(value, func(character rune) bool {
			return character < '!' || character > '~'
		}) == -1 {
			return value, nil
		}
	case PrivateKeyReference:
		if _, err := ParseAppPrivateKey(value); err == nil {
			return value, nil
		}
	}
	clear(value)
	return nil, ErrInvalid
}

// ParseAppPrivateKey validates the GitHub-issued PKCS#1 discovery key.
func ParseAppPrivateKey(value []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(value)
	if block == nil {
		return nil, ErrInvalid
	}
	defer clear(block.Bytes)
	if block.Type != "RSA PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.E != 65537 {
		return nil, ErrInvalid
	}
	return key, nil
}
