package main

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// Core ingress terminates TLS and adds transport metadata to event requests.
// The receiver authenticates the original sensor token and derives its scope.
func coreIngressPeers(getenv func(string) string) ([]netip.Prefix, error) {
	value := getenv("ZASP_EVENT_INGEST_PROXY_CIDRS")
	if value == "" {
		return nil, nil
	}
	if getenv("ZASP_RELEASE_SCOPE") != "core" {
		return nil, errRuntimeUnavailable
	}
	entries := strings.Split(value, ",")
	if len(entries) > 16 {
		return nil, errRuntimeUnavailable
	}
	peers := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		network, err := netip.ParsePrefix(entry)
		if err != nil || network.Bits() == 0 || network.Masked().String() != entry || network.Addr().Is4In6() || slices.Contains(peers, network) {
			return nil, errRuntimeUnavailable
		}
		peers = append(peers, network)
	}
	return peers, nil
}

func eventsBehindCoreIngress(receiver http.Handler, peers []netip.Prefix) http.Handler {
	if len(peers) == 0 {
		return receiver
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		addr, parseErr := netip.ParseAddr(host)
		if err == nil && parseErr == nil && slices.ContainsFunc(peers, func(network netip.Prefix) bool { return network.Contains(addr.Unmap()) }) {
			request := r.Clone(r.Context())
			for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				request.Header.Del(name)
			}
			r = request
		}
		receiver.ServeHTTP(w, r)
	})
}
