package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"syscall"
	"testing"
)

func TestOnlyPublicAddressesMayBeFetched(t *testing.T) {
	for _, text := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "93.184.216.34"} {
		if !publicAddress(netip.MustParseAddr(text)) {
			t.Errorf("%s was not treated as a public address", text)
		}
	}
	for _, text := range []string{"127.0.0.1", "::1", "10.0.0.5", "172.16.3.4", "192.168.1.1", "169.254.169.254", "fd00:ec2::254", "fe80::1", "0.0.0.0", "::", "100.64.1.1", "224.0.0.1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "192.0.2.5", "198.18.0.1", "240.0.0.1", "255.255.255.255", "2001:db8::1"} {
		if publicAddress(netip.MustParseAddr(text)) {
			t.Errorf("%s was treated as a public address", text)
		}
	}
	if publicAddress(netip.Addr{}) {
		t.Error("invalid address was accepted")
	}
}

func TestFetcherRefusesPrivateTargetsRedirectsAndLongBodies(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/hidden", http.StatusFound)
		case "/long":
			w.Write([]byte(strings.Repeat("a", 10000)))
		default:
			w.Write([]byte("own_value\n"))
		}
	}))
	defer srv.Close()
	guarded := fetcher(guard)
	if _, _, err := guarded(context.Background(), srv.URL+"/"); err == nil || hits != 0 {
		t.Fatalf("request was sent to a local address: %v, request count %d", err, hits)
	}
	open := fetcher(func(string, string, syscall.RawConn) error { return nil })
	status, body, err := open(context.Background(), srv.URL+"/")
	if err != nil || status != 200 || string(body) != "own_value\n" {
		t.Fatalf("response: %d %q %v", status, body, err)
	}
	status, _, err = open(context.Background(), srv.URL+"/redirect")
	if err != nil || status != http.StatusFound || hits != 2 {
		t.Fatalf("redirect was followed: %d %v, request count %d", status, err, hits)
	}
	_, body, err = open(context.Background(), srv.URL+"/long")
	if err != nil || len(body) != 4097 {
		t.Fatalf("long body was not limited: %d %v", len(body), err)
	}
}
