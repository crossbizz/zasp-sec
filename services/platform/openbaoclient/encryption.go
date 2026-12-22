package openbaoclient

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// KeyWrapper uses a dedicated Transit encryption key. The version in the
// ciphertext lets Transit unwrap existing data keys after rotation.
type KeyWrapper struct {
	client     *Client
	mount, key string
}

func NewKeyWrapper(config Config, mount, key string, timeout time.Duration) (*KeyWrapper, error) {
	if !ValidPath(mount) || !ValidPath(key) || strings.ContainsAny(mount+key, "/") {
		return nil, ErrUnavailable
	}
	client, err := New(config, timeout)
	if err != nil {
		return nil, err
	}
	return &KeyWrapper{client, mount, key}, nil
}

func (w *KeyWrapper) CloseIdleConnections() { w.client.CloseIdleConnections() }

var transitCiphertext = regexp.MustCompile(`^(vault|openbao):v[1-9][0-9]{0,9}:[A-Za-z0-9+/]{64,256}={0,2}$`)

func (w *KeyWrapper) Wrap(ctx context.Context, key []byte) (string, error) {
	var out struct{ Data struct{ Ciphertext string } }
	if len(key) != 32 || w.client.Do(ctx, http.MethodPost, w.mount+"/encrypt/"+w.key,
		map[string][]byte{"plaintext": key}, &out) != nil || !transitCiphertext.MatchString(out.Data.Ciphertext) {
		return "", ErrUnavailable
	}
	return out.Data.Ciphertext, nil
}

func (w *KeyWrapper) Unwrap(ctx context.Context, ciphertext string) ([]byte, error) {
	var out struct{ Data struct{ Plaintext []byte } }
	if !transitCiphertext.MatchString(ciphertext) || w.client.Do(ctx, http.MethodPost, w.mount+"/decrypt/"+w.key,
		map[string]string{"ciphertext": ciphertext}, &out) != nil || len(out.Data.Plaintext) != 32 {
		clear(out.Data.Plaintext)
		return nil, ErrUnavailable
	}
	return out.Data.Plaintext, nil
}
