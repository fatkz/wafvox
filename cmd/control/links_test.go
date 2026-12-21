package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"wafcore/internal/control/core"
)

func TestLinkAddressDefaultsToThePublicAddress(t *testing.T) {
	public, link := addresses(environment(map[string]string{"CONTROL_PUBLIC_URL": "https://control.example.com"}))
	if public != "https://control.example.com" || link != public {
		t.Fatalf("addresses without a link address: %q %q", public, link)
	}
	public, link = addresses(environment(map[string]string{"CONTROL_PUBLIC_URL": "https://control.example.com", "CONTROL_LINK_URL": "https://panel.example.com"}))
	if public != "https://control.example.com" || link != "https://panel.example.com" {
		t.Fatalf("addresses with a link address: %q %q", public, link)
	}
}

func TestSetupLinkPointsAtTheLinkAddress(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://unused.invalid/unused")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	app, err := core.New(pool, core.Config{PublicURL: "https://control.example.com:8443", LinkURL: "https://panel.example.com:8442/", MFAKey: make([]byte, 32)}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	printSetupLink(&out, app, "set_abc+/=")
	text := out.String()
	if !strings.Contains(text, "\nhttps://panel.example.com:8442/setup?token=set_abc%2B%2F%3D\n") || strings.Contains(text, "8443") {
		t.Fatalf("setup link: %q", text)
	}
}
