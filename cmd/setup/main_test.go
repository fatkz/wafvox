package main

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wafcore/internal/localpki"
	"wafcore/internal/policy"
)

type owned struct {
	uid int
	gid int
}

func tempRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Cleanup(func() {
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				os.Chmod(path, 0o700)
			}
			return nil
		})
	})
	return root
}

func snapshot(t *testing.T, root string) map[string]record {
	t.Helper()
	var out bytes.Buffer
	if err := audit(root, &out); err != nil {
		t.Fatal(err)
	}
	items := map[string]record{}
	scanner := bufio.NewScanner(&out)
	for scanner.Scan() {
		var item record
		if err := json.Unmarshal(scanner.Bytes(), &item); err != nil {
			t.Fatal(err)
		}
		items[item.Path] = item
	}
	return items
}

func setup(t *testing.T, root string, withTest bool, owners map[string]owned) string {
	t.Helper()
	var out bytes.Buffer
	chown := func(path string, uid, gid int) error {
		rel, _ := filepath.Rel(root, path)
		owners[filepath.ToSlash(rel)] = owned{uid, gid}
		return nil
	}
	if err := run([]string{"generate"}, root, withTest, chown, &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestGenerateIsIdempotent(t *testing.T) {
	root := tempRoot(t)
	owners := map[string]owned{}
	setup(t, root, true, owners)
	first := snapshot(t, root)
	setup(t, root, true, owners)
	second := snapshot(t, root)
	if len(first) < 20 {
		t.Fatalf("fewer records than expected: %d", len(first))
	}
	for path, item := range first {
		if second[path] != item {
			t.Errorf("%s changed on the second run", path)
		}
	}
	if len(second) != len(first) {
		t.Errorf("record count changed: %d -> %d", len(first), len(second))
	}
}

func TestGeneratedFilesAreRestricted(t *testing.T) {
	root := tempRoot(t)
	owners := map[string]owned{}
	setup(t, root, true, owners)
	for path, item := range snapshot(t, root) {
		switch {
		case path == ".":
			if item.Mode != "0711" {
				t.Errorf("root directory mode %s", item.Mode)
			}
		case strings.HasPrefix(path, "public"):
			if item.Dir && item.Mode != "0555" || !item.Dir && item.Mode != "0444" {
				t.Errorf("%s mode %s", path, item.Mode)
			}
		case item.Dir && path == "_master":
			if item.Mode != "0700" {
				t.Errorf("%s mode %s", path, item.Mode)
			}
		case item.Dir:
			if item.Mode != "0500" {
				t.Errorf("%s mode %s", path, item.Mode)
			}
		default:
			if item.Mode != "0400" {
				t.Errorf("%s mode %s", path, item.Mode)
			}
		}
	}
	want := map[string]owned{
		"postgres/superuser_password": {70, 70},
		"redis/auth.conf":             {999, 1000},
		"control/tls.key":             {65532, 65532},
		"shop/tls.key":                {65532, 65532},
		"migrate/owner_password":      {65532, 65532},
		"tester/tls.key":              {0, 0},
		"agent/gateway/tls.key":       {65532, 65532},
		"agent/origin/tls.key":        {65532, 65532},
		"agent/state/redis_password":  {65532, 65532},
		"adapter/server/tls.key":      {65532, 65532},
		"adapter/decision/tls.key":    {65532, 65532},
		"adapter/origin/tls.key":      {65532, 65532},
		"agent/policy/signing.pub":    {65532, 65532},
		"agent/gateway":               {65532, 65532},
		"nginx/front/tls.key":         {101, 101},
		"nginx/upstream/tls.key":      {101, 101},
		"apache/front/tls.key":        {82, 82},
		"apache/upstream/client.pem":  {82, 82},
	}
	for path, owner := range want {
		if owners[path] != owner {
			t.Errorf("%s owner %v, expected %v", path, owners[path], owner)
		}
	}
}

func TestTesterMaterialExistsOnlyInTestMode(t *testing.T) {
	root := tempRoot(t)
	setup(t, root, false, map[string]owned{})
	if _, err := os.Stat(filepath.Join(root, "tester")); err == nil {
		t.Fatal("test identity was generated in a production setup")
	}
	if _, err := os.Stat(filepath.Join(root, "_master", "tester-client.key")); err == nil {
		t.Fatal("test key was generated in a production setup")
	}
}

func TestModelSimulatorMaterialExistsOnlyInTestMode(t *testing.T) {
	production := tempRoot(t)
	setup(t, production, false, map[string]owned{})
	for _, path := range []string{"control/test", "_master/aisim-server.key", "_master/aisim_api_key"} {
		if _, err := os.Stat(filepath.Join(production, path)); err == nil {
			t.Fatalf("%s was generated in a production setup", path)
		}
	}
	root := tempRoot(t)
	setup(t, root, true, map[string]owned{})
	items := snapshot(t, root)
	if items["control/test/celeris_api_key"].SHA256 == "" || items["control/test/celeris_api_key"].SHA256 != items["tester/aisim/api_key"].SHA256 {
		t.Fatal("the control plane and the simulator must hold the same synthetic provider key in test mode")
	}
	for _, name := range []string{"tester/aisim/tls.crt", "tester/aisim/tls.key", "tester/aisim/ca.crt"} {
		if items[name].SHA256 == "" {
			t.Fatalf("%s is missing", name)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "tester", "aisim", "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("simulator certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.VerifyHostname("inference.celeris.ai"); err != nil {
		t.Fatalf("the simulator must be able to answer under the provider name inside the test network: %v", err)
	}
	for _, consumer := range []string{"agent", "worker", "web", "shop", "nginx", "apache", "adapter"} {
		for name := range items {
			if strings.HasPrefix(name, consumer+"/") && strings.Contains(name, "celeris") {
				t.Fatalf("%s must not receive provider material: %s", consumer, name)
			}
		}
	}
}

func TestOperatorProviderKeyIsInstalledOnlyForTheControlPlane(t *testing.T) {
	root := tempRoot(t)
	key := "ck_" + strings.Repeat("q", 30)
	var out bytes.Buffer
	chown := func(string, int, int) error { return nil }
	if err := runWith([]string{"generate"}, root, false, chown, &out, key); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "control", "celeris_api_key"))
	if err != nil || strings.TrimSpace(string(data)) != key {
		t.Fatalf("the control plane did not receive the operator key: %v", err)
	}
	info, err := os.Stat(filepath.Join(root, "control", "celeris_api_key"))
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the key file must be private to its owner: %v %v", info.Mode(), err)
	}
	var audited bytes.Buffer
	if err := audit(root, &audited); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), key) || strings.Contains(audited.String(), key) {
		t.Fatal("setup printed the operator key")
	}
	found := 0
	filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return nil
		}
		if content, readErr := os.ReadFile(path); readErr == nil && strings.Contains(string(content), key) {
			found++
			if rel, _ := filepath.Rel(root, path); filepath.ToSlash(rel) != "control/celeris_api_key" {
				t.Errorf("the operator key was written to %s", rel)
			}
		}
		return nil
	})
	if found != 1 {
		t.Fatalf("the operator key must exist in exactly one file, found %d", found)
	}
	if err := runWith([]string{"generate"}, root, false, chown, &bytes.Buffer{}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "control", "celeris_api_key")); err == nil {
		t.Fatal("the key file stayed after the operator removed the key")
	}
	bad := "has spaces " + strings.Repeat("z", 20)
	var refused bytes.Buffer
	err = runWith([]string{"generate"}, root, false, chown, &refused, bad)
	if err == nil || strings.Contains(err.Error(), bad) || strings.Contains(refused.String(), bad) {
		t.Fatalf("a malformed key must be refused without being echoed: %v", err)
	}
}

func TestSharedSecretsAreIdenticalAcrossConsumers(t *testing.T) {
	root := tempRoot(t)
	setup(t, root, true, map[string]owned{})
	items := snapshot(t, root)
	pairs := [][2]string{
		{"migrate/app_password", "control/app_password"},
		{"migrate/superuser_password", "postgres/superuser_password"},
		{"control/ca.crt", "public/ca.crt"},
		{"tester/app_password", "control/app_password"},
	}
	for _, pair := range pairs {
		if items[pair[0]].SHA256 == "" || items[pair[0]].SHA256 != items[pair[1]].SHA256 {
			t.Errorf("%s and %s differ", pair[0], pair[1])
		}
	}
	if items["migrate/owner_password"].SHA256 == items["migrate/app_password"].SHA256 {
		t.Error("two roles share the same password")
	}
	if items["shop/tls.key"].SHA256 == items["control/tls.key"].SHA256 {
		t.Error("two services share the same key")
	}
}

func TestOutputAndAuditNeverContainSecretValues(t *testing.T) {
	root := tempRoot(t)
	message := setup(t, root, true, map[string]owned{})
	var out bytes.Buffer
	if err := audit(root, &out); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pg_superuser_password", "pg_owner_password", "pg_app_password", "redis_password"} {
		value, err := os.ReadFile(filepath.Join(root, "_master", name))
		if err != nil {
			t.Fatal(err)
		}
		if len(value) < 40 {
			t.Fatalf("%s is short: %d", name, len(value))
		}
		if strings.Contains(message, string(value)) || strings.Contains(out.String(), string(value)) {
			t.Fatalf("%s was written to the output", name)
		}
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("key material is in the dump")
	}
}

func TestExportCAWritesOnlyPublicCertificate(t *testing.T) {
	root := tempRoot(t)
	setup(t, root, false, map[string]owned{})
	var out bytes.Buffer
	if err := run([]string{"export-ca"}, root, false, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "-----BEGIN CERTIFICATE-----") || strings.Contains(out.String(), "PRIVATE") {
		t.Fatalf("unexpected output")
	}
}

func TestUnknownCommandFails(t *testing.T) {
	if err := run([]string{"delete"}, tempRoot(t), false, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("unknown command was accepted")
	}
}

func TestAgentReceivesVerifiableStarterBundleWithoutSigningKey(t *testing.T) {
	root := tempRoot(t)
	setup(t, root, false, map[string]owned{})
	public, err := os.ReadFile(filepath.Join(root, "agent", "policy", "signing.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := policy.DecodePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := os.ReadFile(filepath.Join(root, "agent", "policy", "starter.bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := policy.Open(envelope, key, policy.Scope{Tenant: "demo", Environment: "test", Site: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Routes[0].ID != "search-v1" {
		t.Fatalf("unexpected starter route: %s", bundle.Routes[0].ID)
	}
	items := snapshot(t, root)
	for path := range items {
		if strings.HasPrefix(path, "agent/") && strings.Contains(path, "signing.key") {
			t.Fatalf("signing key was distributed to the agent: %s", path)
		}
	}
	if items["control/policy_signing.key"].SHA256 == "" {
		t.Fatal("signing key was not given to the control plane")
	}
	if items["agent/origin/tls.key"].SHA256 == items["agent/gateway/tls.key"].SHA256 {
		t.Fatal("agent uses the same key for two identities")
	}
}

func TestStaleFilesAreRemovedFromConsumerDirectories(t *testing.T) {
	root := tempRoot(t)
	owners := map[string]owned{}
	setup(t, root, false, owners)
	dir := filepath.Join(root, "agent")
	os.Chmod(dir, 0o700)
	if err := os.MkdirAll(filepath.Join(dir, "old"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "old", "stale.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	setup(t, root, false, owners)
	if _, err := os.Stat(filepath.Join(dir, "old")); err == nil {
		t.Fatal("old file was not cleaned up")
	}
}

func TestAgentAuthorityIsSeparateAndHeldOnlyByControl(t *testing.T) {
	root := tempRoot(t)
	setup(t, root, true, map[string]owned{})
	items := snapshot(t, root)
	for _, name := range []string{"control/agent_ca.crt", "control/agent_ca.key", "control/mfa.key", "control/setup_token"} {
		if items[name].SHA256 == "" {
			t.Fatalf("%s was not given to the control plane", name)
		}
	}
	if items["control/agent_ca.crt"].SHA256 == items["control/ca.crt"].SHA256 || items["control/agent_ca.key"].SHA256 == items["_master/ca.key"].SHA256 {
		t.Fatal("agent identity certificate is the same as the local root")
	}
	held := map[string]string{"agent_ca.key": items["control/agent_ca.key"].SHA256, "mfa.key": items["control/mfa.key"].SHA256, "setup_token": items["control/setup_token"].SHA256}
	for path, item := range items {
		if item.Dir || strings.HasPrefix(path, "control/") || strings.HasPrefix(path, "_master/") {
			continue
		}
		for name, sum := range held {
			if item.SHA256 == sum {
				t.Errorf("file %s also exists at path %s", name, path)
			}
		}
	}
	cert, err := os.ReadFile(filepath.Join(root, "control", "agent_ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(root, "control", "agent_ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := localpki.LoadAuthority(cert, key); err != nil {
		t.Fatalf("agent identity certificate and key do not match: %v", err)
	}
	before := items["control/agent_ca.key"].SHA256
	setup(t, root, true, map[string]owned{})
	if after := snapshot(t, root)["control/agent_ca.key"].SHA256; after != before {
		t.Fatal("second setup changed the agent identity key")
	}
	if items["agent/control/ca.crt"].SHA256 != items["control/ca.crt"].SHA256 {
		t.Fatal("agent did not receive the root certificate to verify the control plane")
	}
}

func certificatesIn(t *testing.T, path string) []*x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := []*x509.Certificate{}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cert)
	}
}

func TestEntryAuthoritySignsOnlyTheAgentEntryListener(t *testing.T) {
	root := tempRoot(t)
	setup(t, root, true, map[string]owned{})
	items := snapshot(t, root)
	for _, name := range []string{"agent/entry/tls.crt", "agent/entry/tls.key", "agent/entry/ca.crt", "nginx/upstream/agents-ca.crt", "apache/upstream/agents-ca.crt"} {
		if items[name].SHA256 == "" {
			t.Fatalf("%s was not written", name)
		}
	}
	authority := items["_master/entry_ca.crt"].SHA256
	if authority == "" || items["nginx/upstream/agents-ca.crt"].SHA256 != authority || items["apache/upstream/agents-ca.crt"].SHA256 != authority {
		t.Fatal("the exported agent authority of both entry servers must be the entry authority")
	}
	if authority == items["_master/ca.crt"].SHA256 || authority == items["_master/agent_ca.crt"].SHA256 {
		t.Fatal("the entry authority must be separate from the root and the agent identity authority")
	}
	for path, item := range items {
		if !item.Dir && path != "_master/entry_ca.key" && item.SHA256 == items["_master/entry_ca.key"].SHA256 {
			t.Errorf("the key of the entry authority also exists at %s", path)
		}
	}
	issuers := certificatesIn(t, filepath.Join(root, "_master", "entry_ca.crt"))
	if len(issuers) != 1 || !issuers[0].IsCA {
		t.Fatal("the entry authority certificate is missing")
	}
	signed := []string{}
	for path, item := range items {
		if item.Dir || strings.HasSuffix(path, ".key") || strings.HasPrefix(path, "_master/") || strings.HasPrefix(path, "agent/policy/") || strings.HasPrefix(path, "agent/state/") || strings.HasPrefix(path, "agent/session/") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil || !bytes.Contains(data, []byte("BEGIN CERTIFICATE")) {
			continue
		}
		for _, cert := range certificatesIn(t, filepath.Join(root, filepath.FromSlash(path))) {
			if !cert.IsCA && cert.CheckSignatureFrom(issuers[0]) == nil {
				signed = append(signed, path)
			}
		}
	}
	if len(signed) != 1 || signed[0] != "agent/entry/tls.crt" {
		t.Fatalf("the entry authority must sign the agents' entry listener certificate and nothing else, signed: %v", signed)
	}
	listener := certificatesIn(t, filepath.Join(root, "agent", "entry", "tls.crt"))[0]
	pool := x509.NewCertPool()
	pool.AddCert(issuers[0])
	for _, name := range []string{"agent", "agent2"} {
		if _, err := listener.Verify(x509.VerifyOptions{Roots: pool, DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Fatalf("the entry listener certificate does not verify as %s: %v", name, err)
		}
	}
	if items["agent/entry/ca.crt"].SHA256 != items["_master/ca.crt"].SHA256 {
		t.Fatal("the entry listener must verify entry clients with the root that issued their certificates")
	}
	if items["agent/gateway/tls.crt"].SHA256 != items["_master/gateway-server.crt"].SHA256 {
		t.Fatal("the gateway certificate of the agents must stay as it is")
	}
	bundle := certificatesIn(t, filepath.Join(root, "nginx", "upstream", "ca.crt"))
	if len(bundle) != 2 || !bundle[0].Equal(certificatesIn(t, filepath.Join(root, "_master", "ca.crt"))[0]) || !bundle[1].Equal(issuers[0]) {
		t.Fatal("the bundled NGINX entry must trust the root and the entry authority")
	}
	if items["apache/upstream/ca.crt"].SHA256 != items["_master/ca.crt"].SHA256 {
		t.Fatal("the stock Apache entry must keep its root")
	}
}

func TestClickHouseSecretsAreGeneratedForControl(t *testing.T) {
	root := tempRoot(t)
	setup(t, root, false, map[string]owned{})
	items := snapshot(t, root)
	for _, name := range []string{"control/clickhouse_password", "control/clickhouse_reader_password"} {
		item, found := items[name]
		if !found || item.SHA256 == "" {
			t.Fatalf("%s was not generated", name)
		}
	}
	if items["control/clickhouse_password"].SHA256 == items["control/clickhouse_reader_password"].SHA256 {
		t.Error("writer and reader share the same clickhouse password")
	}
	data, err := os.ReadFile(filepath.Join(root, "control", "clickhouse_password"))
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(data))) < 20 {
		t.Error("clickhouse writer password is too short")
	}
}
