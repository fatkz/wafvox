package stage01

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wafcore/internal/localpki"
	"wafcore/tests/kit"
)

type searchReply struct {
	Query string `json:"query"`
	Page  int    `json:"page"`
	Items []struct {
		ID    string  `json:"id"`
		Name  string  `json:"name"`
		Price float64 `json:"price"`
	} `json:"items"`
}

func shop(t *testing.T) *http.Client {
	t.Helper()
	return kit.Client(kit.TLS(t, "shop", true))
}

func TestValidSearchReachesOriginExactlyOnce(t *testing.T) {
	kit.ResetShopCounter(t)
	reply := kit.Do(t, shop(t), kit.Request(t, http.MethodGet, kit.Env(t, "SHOP_URL")+"/search?q=C%2B%2B+book&page=2", nil))
	if reply.Status != http.StatusOK {
		t.Fatalf("search status %d", reply.Status)
	}
	var body searchReply
	kit.JSON(t, reply, &body)
	if body.Query != "C++ book" || body.Page != 2 || len(body.Items) == 0 {
		t.Fatalf("unexpected search reply: %+v", body)
	}
	counter := kit.ShopCounter(t)
	if counter.Total != 1 || counter.Routes["GET /search"] != 1 {
		t.Fatalf("unexpected origin counter: %+v", counter)
	}
}

func TestSearchKeepsMeaningOfLegitimateInputs(t *testing.T) {
	kit.ResetShopCounter(t)
	inputs := map[string]string{
		"q=O%27Neill":   "O'Neill",
		"q=RTX-4090+Ti": "RTX-4090 Ti",
		"q=a%2Bb":       "a+b",
	}
	var samples struct {
		Searches []struct {
			Raw  string `json:"raw"`
			Want string `json:"want"`
		} `json:"searches"`
	}
	kit.Samples(t, "unicode_samples.json", &samples)
	if len(samples.Searches) != 2 {
		t.Fatalf("unicode search sample count %d", len(samples.Searches))
	}
	for _, sample := range samples.Searches {
		inputs[sample.Raw] = sample.Want
	}
	for raw, want := range inputs {
		reply := kit.Do(t, shop(t), kit.Request(t, http.MethodGet, kit.Env(t, "SHOP_URL")+"/search?"+raw, nil))
		var body searchReply
		kit.JSON(t, reply, &body)
		if reply.Status != http.StatusOK || body.Query != want || body.Page != 1 {
			t.Errorf("%s: status %d reply %+v", raw, reply.Status, body)
		}
	}
	if counter := kit.ShopCounter(t); counter.Total != int64(len(inputs)) {
		t.Fatalf("origin counter %d, want %d", counter.Total, len(inputs))
	}
}

func TestEchoPreservesBodyBytes(t *testing.T) {
	kit.ResetShopCounter(t)
	var samples struct {
		EchoBody string `json:"echo_body"`
	}
	kit.Samples(t, "unicode_samples.json", &samples)
	if samples.EchoBody == "" {
		t.Fatal("echo body sample is empty")
	}
	payload := []byte(samples.EchoBody)
	req := kit.Request(t, http.MethodPost, kit.Env(t, "SHOP_URL")+"/echo?source=test", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	reply := kit.Do(t, shop(t), req)
	if reply.Status != http.StatusOK {
		t.Fatalf("echo status %d", reply.Status)
	}
	var body struct {
		Method     string `json:"method"`
		RawQuery   string `json:"raw_query"`
		BodyLength int    `json:"body_length"`
		BodySHA256 string `json:"body_sha256"`
		ClientName string `json:"client_name"`
	}
	kit.JSON(t, reply, &body)
	sum := sha256.Sum256(payload)
	if body.Method != "POST" || body.RawQuery != "source=test" || body.BodyLength != len(payload) || body.BodySHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("unexpected echo: %+v", body)
	}
	if body.ClientName != "tester" {
		t.Fatalf("client identity %q", body.ClientName)
	}
	if counter := kit.ShopCounter(t); counter.Total != 1 || counter.Routes["POST /echo"] != 1 {
		t.Fatalf("unexpected origin counter: %+v", counter)
	}
}

func TestHealthRequestsAreNotCounted(t *testing.T) {
	kit.ResetShopCounter(t)
	reply := kit.Do(t, shop(t), kit.Request(t, http.MethodGet, kit.Env(t, "SHOP_URL")+"/healthz", nil))
	if reply.Status != http.StatusOK {
		t.Fatalf("health status %d", reply.Status)
	}
	if counter := kit.ShopCounter(t); counter.Total != 0 {
		t.Fatalf("health request was counted: %+v", counter)
	}
}

func refused(t *testing.T, url string, cfg *tls.Config) {
	t.Helper()
	client := kit.Client(cfg)
	resp, err := client.Do(kit.Request(t, http.MethodGet, url, nil))
	if err == nil {
		resp.Body.Close()
		t.Fatalf("unauthenticated client received a response: %d", resp.StatusCode)
	}
}

func TestOriginRefusesClientsWithoutTrustedIdentity(t *testing.T) {
	kit.ResetShopCounter(t)
	url := kit.Env(t, "SHOP_URL") + "/search?q=book"
	refused(t, url, kit.TLS(t, "shop", false))

	foreign, err := localpki.NewAuthority("Foreign Root", time.Now())
	kit.Infra(t, err, "foreign root")
	leaf, err := foreign.Issue(localpki.LeafSpec{CommonName: "agent", Client: true}, time.Now())
	kit.Infra(t, err, "foreign certificate")
	pair, err := tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	kit.Infra(t, err, "foreign key pair")
	cfg := kit.TLS(t, "shop", false)
	cfg.Certificates = []tls.Certificate{pair}
	refused(t, url, cfg)

	if counter := kit.ShopCounter(t); counter.Total != 0 {
		t.Fatalf("refused connection was counted by the origin: %+v", counter)
	}
}

func TestCounterHooksRefuseAnonymousClients(t *testing.T) {
	refused(t, kit.Env(t, "SHOP_HOOKS_URL")+"/__test/counter", kit.TLS(t, "shop", false))
}

func TestTestHooksAreAbsentFromApplicationListener(t *testing.T) {
	reply := kit.Do(t, shop(t), kit.Request(t, http.MethodGet, kit.Env(t, "SHOP_URL")+"/__test/counter", nil))
	if reply.Status != http.StatusNotFound {
		t.Fatalf("test hook answered on the application listener: %d", reply.Status)
	}
}

func TestTesterHoldsNoAuthorityOrForeignSecrets(t *testing.T) {
	dir := kit.Env(t, "SECRETS_DIR")
	entries, err := os.ReadDir(dir)
	kit.Infra(t, err, "secrets directory")
	allowed := map[string]bool{"tls.crt": true, "tls.key": true, "ca.crt": true, "app_password": true, "redis_password": true, "identities": true, "sim": true, "aisim": true, "hooksim": true}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			t.Errorf("tester identity sees an unexpected file: %s", entry.Name())
		}
	}
	roles, err := os.ReadDir(filepath.Join(dir, "identities"))
	kit.Infra(t, err, "tester identities")
	for _, role := range roles {
		files, err := os.ReadDir(filepath.Join(dir, "identities", role.Name()))
		kit.Infra(t, err, "tester identity")
		for _, file := range files {
			if name := file.Name(); name != "tls.crt" && name != "tls.key" && name != "ca.crt" {
				t.Errorf("identity %s carries an unexpected file: %s", role.Name(), name)
			}
		}
		data, err := os.ReadFile(filepath.Join(dir, "identities", role.Name(), "tls.crt"))
		kit.Infra(t, err, "tester certificate")
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatalf("could not read the %s certificate", role.Name())
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		kit.Infra(t, err, "tester certificate")
		if cert.Subject.CommonName != "tester-"+role.Name() || len(cert.DNSNames) != 0 || cert.IsCA {
			t.Errorf("identity %s carries a non-test name: %q", role.Name(), cert.Subject.CommonName)
		}
	}
	for _, name := range []string{"ca.key", "superuser_password", "owner_password"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("tester identity can reach the %s file", name)
		}
	}
}
