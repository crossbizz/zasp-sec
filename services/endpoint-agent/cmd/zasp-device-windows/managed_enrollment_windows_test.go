//go:build windows

package main

import (
	"crypto/x509"
	"net/url"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestIntuneCertificateSelector(t *testing.T) {
	const group = "2d15666a-5282-4941-94c8-98de935a3c53"
	const device = "b3e436d9-c051-4f7a-871a-0e857b6a3a73"
	const identity = "urn:zasp:mdm-device:intune:" + group + ":" + device
	now := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		uris   []string
		past   bool
		accept bool
	}{
		{"device", []string{identity}, false, true},
		{"extra vendor SAN", []string{identity, "tag:microsoft.com,2022-09-14:sid:fixture"}, false, true},
		{"outside group", []string{"urn:zasp:mdm-device:intune:" + device + ":" + group}, false, false},
		{"different MDM", []string{"urn:zasp:mdm-device:jamf:" + group + ":" + device}, false, false},
		{"raw identifier", []string{"urn:zasp:mdm-device:intune:" + group + ":employee@zasp.invalid"}, false, false},
		{"ambiguous", []string{identity, identity}, false, false},
		{"expired", []string{identity}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			if tc.past {
				cert.NotAfter = now
			}
			for _, s := range tc.uris {
				u, err := url.Parse(s)
				if err != nil {
					t.Fatal(err)
				}
				cert.URIs = append(cert.URIs, u)
			}
			_, err := endpointprotocol.ManagedCertificateIdentity(cert, "intune", "pid_"+group, now)
			got := err == nil
			if got != tc.accept {
				t.Fatalf("selected=%t, want %t", got, tc.accept)
			}
		})
	}
}
