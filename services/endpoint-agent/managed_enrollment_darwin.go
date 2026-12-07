//go:build darwin && cgo

package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static OSStatus managedSecret(const char *service, const char *account, const char *value) {
 SecKeychainRef chain = NULL;
 OSStatus status = SecKeychainOpen("/Library/Keychains/System.keychain", &chain);
 if (status != errSecSuccess) return status;
 SecKeychainSetUserInteractionAllowed(false);
 status = SecKeychainAddGenericPassword(chain, (UInt32)strlen(service), service,
   (UInt32)strlen(account), account, (UInt32)strlen(value), value, NULL);
 CFRelease(chain);
 return status;
}

static uintptr_t managedKeychainIdentities(void) {
 SecKeychainRef chain = NULL;
 OSStatus status = SecKeychainOpen("/Library/Keychains/System.keychain", &chain);
 if (status != errSecSuccess) return 0;
 SecKeychainSetUserInteractionAllowed(false);
 const void *chains[] = { chain };
 CFArrayRef scope = CFArrayCreate(kCFAllocatorDefault, chains, 1, &kCFTypeArrayCallBacks);
 CFMutableDictionaryRef query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
   &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
 CFDictionarySetValue(query, kSecClass, kSecClassIdentity);
 CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitAll);
 CFDictionarySetValue(query, kSecMatchSearchList, scope);
 CFDictionarySetValue(query, kSecReturnRef, kCFBooleanTrue);
 CFTypeRef found = NULL;
 status = SecItemCopyMatching(query, &found);
 CFRelease(query);
 CFRelease(scope);
 CFRelease(chain);
 if (status != errSecSuccess || !found) return 0;
 if (CFGetTypeID(found) != CFArrayGetTypeID()) {
   CFRelease(found);
   return 0;
 }
 return (uintptr_t)found;
}

static uintptr_t managedCertificateDER(uintptr_t identity) {
 SecCertificateRef cert = NULL;
 if (SecIdentityCopyCertificate((SecIdentityRef)identity, &cert) != errSecSuccess) return 0;
 CFDataRef der = SecCertificateCopyData(cert);
 CFRelease(cert);
 return (uintptr_t)der;
}

static uintptr_t managedCopyPrivateKey(uintptr_t identity) {
 SecKeyRef key = NULL;
 if (SecIdentityCopyPrivateKey((SecIdentityRef)identity, &key) != errSecSuccess) return 0;
 return (uintptr_t)key;
}

static uintptr_t managedSignDigest(uintptr_t keyHandle, const UInt8 *digest, CFIndex size, int rsa) {
 SecKeyRef key = (SecKeyRef)keyHandle;
 SecKeyAlgorithm algorithm = rsa ? kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256 : kSecKeyAlgorithmECDSASignatureDigestX962SHA256;
 if (!SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeSign, algorithm)) return 0;
 CFDataRef value = CFDataCreate(kCFAllocatorDefault, digest, size);
 if (!value) return 0;
 CFDataRef signature = SecKeyCreateSignature(key, algorithm, value, NULL);
 CFRelease(value);
 return (uintptr_t)signature;
}

static void managedRelease(uintptr_t value) { CFRelease((CFTypeRef)value); }
static CFIndex managedIdentityCount(uintptr_t value) { return CFArrayGetCount((CFArrayRef)value); }
static uintptr_t managedIdentityAt(uintptr_t value, CFIndex index) {
 return (uintptr_t)CFArrayGetValueAtIndex((CFArrayRef)value, index);
}
static CFIndex managedDataLength(uintptr_t value) { return CFDataGetLength((CFDataRef)value); }
static const UInt8 *managedDataBytes(uintptr_t value) { return CFDataGetBytePtr((CFDataRef)value); }
*/
import "C"

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"io"
	"time"
	"unsafe"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func createManagedMacSecret(service, account, value string) error {
	name := C.CString(service)
	defer C.free(unsafe.Pointer(name))
	user := C.CString(account)
	defer C.free(unsafe.Pointer(user))
	secret := C.CString(value)
	defer C.free(unsafe.Pointer(secret))
	result := C.managedSecret(name, user, secret)
	if result != C.errSecSuccess && result != C.errSecDuplicateItem {
		return errUnavailable
	}
	return nil
}

type macCertificateSigner struct {
	key    C.uintptr_t
	public crypto.PublicKey
}

func (s macCertificateSigner) Public() crypto.PublicKey { return s.public }
func (s macCertificateSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != crypto.SHA256 || len(digest) != crypto.SHA256.Size() {
		return nil, errInvalid
	}
	var rsaKey C.int
	switch s.public.(type) {
	case *rsa.PublicKey:
		rsaKey = 1
	case *ecdsa.PublicKey:
	default:
		return nil, errInvalid
	}
	signature := C.managedSignDigest(s.key, (*C.UInt8)(unsafe.Pointer(&digest[0])), C.CFIndex(len(digest)), rsaKey)
	if signature == 0 {
		return nil, errUnavailable
	}
	defer C.managedRelease(signature)
	size := C.managedDataLength(signature)
	if size < 1 || size > 512 {
		return nil, errInvalid
	}
	return C.GoBytes(unsafe.Pointer(C.managedDataBytes(signature)), C.int(size)), nil
}

func macEnrollmentCertificate(group string) (macEnrollmentChain, macEnrollmentSigner, func(), error) {
	identities := C.managedKeychainIdentities()
	if identities == 0 {
		return nil, nil, nil, errUnavailable
	}
	defer C.managedRelease(identities)
	count := C.managedIdentityCount(identities)
	if count < 1 || count > 4096 {
		return nil, nil, nil, errUnavailable
	}
	var chosen C.uintptr_t
	var certificate *x509.Certificate
	var identity string
	now := time.Now()
	for index := C.CFIndex(0); index < count; index++ {
		item := C.managedIdentityAt(identities, index)
		raw := C.managedCertificateDER(item)
		if raw == 0 {
			continue
		}
		var leaf *x509.Certificate
		if size := C.managedDataLength(raw); size > 0 && size <= 8192 {
			leaf, _ = x509.ParseCertificate(C.GoBytes(unsafe.Pointer(C.managedDataBytes(raw)), C.int(size)))
		}
		C.managedRelease(raw)
		subject, err := endpointprotocol.ManagedCertificateIdentity(leaf, "jamf", group, now)
		if err != nil || (certificate != nil && !leaf.NotAfter.After(certificate.NotAfter) && subject == identity) {
			continue
		}
		if identity != "" && identity != subject {
			return nil, nil, nil, errInvalid
		}
		chosen, certificate, identity = item, leaf, subject
	}
	if chosen == 0 {
		return nil, nil, nil, errUnavailable
	}
	key := C.managedCopyPrivateKey(chosen)
	if key == 0 {
		return nil, nil, nil, errUnavailable
	}
	cleanup := func() { C.managedRelease(key) }
	return macEnrollmentChain{certificate}, macCertificateSigner{key: key, public: certificate.PublicKey}, cleanup, nil
}
