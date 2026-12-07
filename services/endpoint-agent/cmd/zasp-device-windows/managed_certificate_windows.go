//go:build windows

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
	"golang.org/x/sys/windows"
)

var (
	ncrypt         = windows.NewLazySystemDLL("ncrypt.dll")
	ncryptSignHash = ncrypt.NewProc("NCryptSignHash")
	ncryptFree     = ncrypt.NewProc("NCryptFreeObject")
)

type certificateSigner struct {
	key    windows.Handle
	public crypto.PublicKey
}

func (s certificateSigner) Public() crypto.PublicKey { return s.public }

func (s certificateSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != crypto.SHA256 || len(digest) != crypto.SHA256.Size() {
		return nil, invalid
	}
	signatureSize := 0
	var paddingInfo struct{ Alg *uint16 }
	var padding unsafe.Pointer
	var flags uintptr
	switch key := s.public.(type) {
	case *rsa.PublicKey:
		paddingInfo.Alg = windows.StringToUTF16Ptr("SHA256")
		padding = unsafe.Pointer(&paddingInfo)
		flags = 2 // NCRYPT_PAD_PKCS1_FLAG
		signatureSize = key.Size()
	case *ecdsa.PublicKey:
		signatureSize = 2 * ((key.Params().BitSize + 7) / 8)
	default:
		return nil, invalid
	}
	if signatureSize <= 0 || signatureSize > 1024 {
		return nil, invalid
	}
	signature := make([]byte, signatureSize)
	var n uint32
	const ncryptSilent = 0x40
	status, _, _ := ncryptSignHash.Call(uintptr(s.key), uintptr(padding),
		uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&signature[0])), uintptr(len(signature)),
		uintptr(unsafe.Pointer(&n)), flags|ncryptSilent)
	runtime.KeepAlive(paddingInfo)
	if status != 0 || n != uint32(signatureSize) {
		return nil, fmt.Errorf("Windows certificate signing failed (0x%08x)", uint32(status))
	}
	if _, ok := s.public.(*ecdsa.PublicKey); ok {
		half := len(signature) / 2
		return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(signature[:half]), new(big.Int).SetBytes(signature[half:])})
	}
	return signature, nil
}

func parseStoreCertificate(c *windows.CertContext) (*x509.Certificate, error) {
	if c == nil || c.EncodedCert == nil || c.Length == 0 || c.Length > 32<<10 {
		return nil, invalid
	}
	der := append([]byte(nil), unsafe.Slice(c.EncodedCert, int(c.Length))...)
	return x509.ParseCertificate(der)
}

// intuneCertificate opens the device identity from the machine store and keeps its
// key handle local. Server-side group trust still validates the chain and proof.
func intuneCertificate(group string) ([]*x509.Certificate, crypto.Signer, func(), error) {
	my := windows.StringToUTF16Ptr("MY")
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG,
		uintptr(unsafe.Pointer(my)))
	runtime.KeepAlive(my)
	if err != nil {
		return nil, nil, nil, err
	}
	var selected, candidate *windows.CertContext
	var leaf *x509.Certificate
	var identity string
	closeStore := func() {
		if selected != nil {
			_ = windows.CertFreeCertificateContext(selected)
		}
		_ = windows.CertCloseStore(store, 0)
	}
	now := time.Now().UTC()
	for {
		candidate, err = windows.CertEnumCertificatesInStore(store, candidate)
		if err != nil {
			break
		}
		cert, err := parseStoreCertificate(candidate)
		if err != nil {
			continue
		}
		found, err := endpointprotocol.ManagedCertificateIdentity(cert, "intune", group, now)
		if err != nil {
			continue
		}
		if identity != "" && identity != found {
			_ = windows.CertFreeCertificateContext(candidate)
			closeStore()
			return nil, nil, nil, invalid
		}
		identity = found
		if leaf != nil && !cert.NotAfter.After(leaf.NotAfter) {
			continue
		}
		if selected != nil {
			_ = windows.CertFreeCertificateContext(selected)
		}
		selected = windows.CertDuplicateCertificateContext(candidate)
		leaf = cert
	}
	if selected == nil || !isEndOfCertificateStore(err) {
		closeStore()
		return nil, nil, nil, fmt.Errorf("assigned Intune device certificate unavailable")
	}
	var key windows.Handle
	var keySpec uint32
	var release bool
	flags := uint32(windows.CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | windows.CRYPT_ACQUIRE_SILENT_FLAG | windows.CRYPT_ACQUIRE_COMPARE_KEY_FLAG)
	if err := windows.CryptAcquireCertificatePrivateKey(selected, flags, nil, &key, &keySpec, &release); err != nil {
		closeStore()
		return nil, nil, nil, err
	}
	cleanup := func() {
		if release {
			if keySpec == windows.CERT_NCRYPT_KEY_SPEC {
				_, _, _ = ncryptFree.Call(uintptr(key))
			} else {
				_ = windows.CryptReleaseContext(key, 0)
			}
		}
		closeStore()
	}
	if keySpec != windows.CERT_NCRYPT_KEY_SPEC {
		cleanup()
		return nil, nil, nil, invalid
	}
	chain, err := machineCertificateChain(selected)
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	return chain, certificateSigner{key: key, public: leaf.PublicKey}, cleanup, nil
}

func isEndOfCertificateStore(err error) bool {
	return err == syscall.Errno(windows.CRYPT_E_NOT_FOUND) || err == windows.ERROR_NO_MORE_FILES
}

func machineCertificateChain(leaf *windows.CertContext) ([]*x509.Certificate, error) {
	const localMachineEngine = windows.Handle(1)
	const cacheOnly = 4 // CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
	var ctx *windows.CertChainContext
	para := windows.CertChainPara{Size: uint32(unsafe.Sizeof(windows.CertChainPara{}))}
	if err := windows.CertGetCertificateChain(localMachineEngine, leaf, nil, 0, &para, cacheOnly, 0, &ctx); err != nil {
		return nil, err
	}
	defer windows.CertFreeCertificateChain(ctx)
	if ctx.ChainCount != 1 || ctx.Chains == nil || *ctx.Chains == nil {
		return nil, invalid
	}
	chain := *ctx.Chains
	if chain.NumElements < 1 || chain.NumElements > 4 || chain.Elements == nil {
		return nil, invalid
	}
	certs := make([]*x509.Certificate, 0, chain.NumElements)
	for _, c := range unsafe.Slice(chain.Elements, int(chain.NumElements)) {
		if c == nil {
			return nil, invalid
		}
		cert, err := parseStoreCertificate(c.CertContext)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}
