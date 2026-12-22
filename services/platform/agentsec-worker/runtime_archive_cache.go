package main

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeevent"
)

// Only the current durable worker lease may open or populate a cache entry.
// The session-search outbox has its own lease, independent of the raw index.
type runtimeArchiveLeaseKey struct{}
type runtimeArchiveCredentials struct {
	worker, token string
	session       bool
}

func (runtimeArchiveCredentials) String() string { return "runtime-archive-credentials[redacted]" }

type runtimeArchiveEnvelopeStore interface {
	RuntimeArchiveEnvelope(context.Context, domain.Scope, domain.ProductID, int64, string, string, string, string, [32]byte, []byte) ([]byte, error)
}

// Two bytes of wrapped-key length, the wrapped key, one codec byte and
// the standard 12-byte GCM nonce and 16-byte authentication tag.
const runtimeArchiveEnvelopeOverhead = 2 + 8192 + 1 + 12 + 16

type runtimeArchiveCache struct {
	database runtimeArchiveEnvelopeStore
	keys     runtimeCacheKeyWrapper
}

func (c *runtimeArchiveCache) close() {
	if c != nil {
		if closer, ok := c.keys.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
}

// Scope, sensor, generation and batch are included in the canonical S3
// reference checked before either path. Bind the exact version, checksum,
// owner and local encryption policy too. A key or policy change forces a
// fresh S3 verification, even with a live database entry.
func (cfg runtimeArchiveExecutorConfig) archiveAAD(lease runtimeevent.StageLease) []byte {
	hash := sha256.New()
	for _, part := range []string{"zasp.runtime-archive-cache.v1", cfg.ExpectedOwner, cfg.Encryption, cfg.KMSKeyARN, lease.InputReference, lease.InputVersionID} {
		hash.Write([]byte(part))
		hash.Write([]byte{0})
	}
	hash.Write(lease.InputDigest[:])
	return hash.Sum(nil)
}

func archiveCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errRuntimeUnavailable
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (c *runtimeArchiveCache) envelope(ctx context.Context, lease runtimeevent.StageLease, credentials runtimeArchiveCredentials, body []byte) ([]byte, error) {
	return c.database.RuntimeArchiveEnvelope(ctx, lease.Scope, lease.BatchID, lease.Generation, credentials.worker, credentials.token, lease.InputReference, lease.InputVersionID, lease.InputDigest, body)
}

// Cache failures are misses. Every hit is an independent buffer for the
// consumer to erase. No unverified bytes reach a stage or its receipt.
func (cfg runtimeArchiveExecutorConfig) cached(ctx context.Context, lease runtimeevent.StageLease) []byte {
	auth, ok := ctx.Value(runtimeArchiveLeaseKey{}).(runtimeArchiveCredentials)
	if !ok || cfg.Cache == nil {
		return nil
	}
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	envelope, err := cfg.Cache.envelope(bounded, lease, auth, nil)
	if err != nil || len(envelope) < 2 {
		return nil
	}
	size := int(binary.BigEndian.Uint16(envelope))
	if size == 0 || size > 8192 || len(envelope) <= size+2 || int64(len(envelope)) > cfg.MaximumBytes+runtimeArchiveEnvelopeOverhead {
		return nil
	}
	key, err := cfg.Cache.keys.Unwrap(bounded, string(envelope[2:2+size]))
	defer clear(key)
	if err != nil || bounded.Err() != nil {
		return nil
	}
	aead, err := archiveCipher(key)
	if err != nil {
		return nil
	}
	sealed := envelope[2+size:]
	plain, err := aead.Open(sealed[:0], nil, sealed, cfg.archiveAAD(lease))
	if err != nil || len(plain) < 2 {
		return nil
	}
	defer clear(plain)
	var body []byte
	switch plain[0] {
	case 0:
		body = bytes.Clone(plain[1:])
	case 1:
		reader := flate.NewReader(bytes.NewReader(plain[1:]))
		body, err = io.ReadAll(io.LimitReader(reader, cfg.MaximumBytes+1))
		if reader.Close() != nil || err != nil {
			clear(body)
			return nil
		}
	default:
		return nil
	}
	if len(body) == 0 || int64(len(body)) > cfg.MaximumBytes || sha256.Sum256(body) != lease.InputDigest || bounded.Err() != nil {
		clear(body)
		return nil
	}
	return body
}

// Compress before encryption to keep repetitive JSON off the database wire.
// Envelope v1 is a uint16 wrapped-key length, wrapped key, then authenticated
// AES-256-GCM output (random nonce, codec byte and payload, authentication tag).
func (cfg runtimeArchiveExecutorConfig) remember(ctx context.Context, lease runtimeevent.StageLease, body []byte) {
	auth, ok := ctx.Value(runtimeArchiveLeaseKey{}).(runtimeArchiveCredentials)
	if !ok || auth.session || cfg.Cache == nil || ctx.Err() != nil {
		return
	}
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	key := make([]byte, 32)
	defer clear(key)
	rand.Read(key)
	wrapped, err := cfg.Cache.keys.Wrap(bounded, key)
	if err != nil || len(wrapped) == 0 || len(wrapped) > 8192 || bounded.Err() != nil {
		return
	}
	aead, err := archiveCipher(key)
	if err != nil {
		return
	}
	var packed bytes.Buffer
	packed.WriteByte(1)
	if len(body) >= 4096 {
		writer, err := flate.NewWriter(&packed, flate.BestSpeed)
		if err != nil {
			return
		}
		_, err = writer.Write(body)
		if writer.Close() != nil || err != nil {
			return
		}
	}
	if packed.Len() == 1 || packed.Len() > len(body) {
		packed.Reset()
		packed.WriteByte(0)
		packed.Write(body)
	}
	defer clear(packed.Bytes())
	envelope := make([]byte, 2+len(wrapped), 2+len(wrapped)+packed.Len()+aead.Overhead())
	binary.BigEndian.PutUint16(envelope, uint16(len(wrapped)))
	copy(envelope[2:], wrapped)
	envelope = aead.Seal(envelope, nil, packed.Bytes(), cfg.archiveAAD(lease))
	_, _ = cfg.Cache.envelope(bounded, lease, auth, envelope)
}
