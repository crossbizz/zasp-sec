//go:build !darwin || !cgo

package main

func macEnrollmentCertificate(string) (macEnrollmentChain, macEnrollmentSigner, func(), error) {
	return nil, nil, nil, errUnavailable
}

func createManagedMacSecret(string, string, string) error { return errUnavailable }
