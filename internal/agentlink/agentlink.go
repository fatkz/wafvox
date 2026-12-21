package agentlink

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"wafcore/internal/aisample"
	"wafcore/internal/modelwire"
	"wafcore/internal/policysync"
	"wafcore/internal/usagewire"
)

type Identity struct {
	AgentID        string    `json:"agent_id"`
	OrganizationID string    `json:"organization_id"`
	SiteID         string    `json:"site_id"`
	EnvironmentID  string    `json:"environment_id"`
	Hostname       string    `json:"hostname"`
	NotAfter       time.Time `json:"not_after"`
	CertPEM        []byte    `json:"-"`
	KeyPEM         []byte    `json:"-"`
}

type Link struct {
	Base       string
	ServerName string
	Roots      *x509.CertPool
	Timeout    time.Duration
}

type issued struct {
	AgentID        string    `json:"agent_id"`
	OrganizationID string    `json:"organization_id"`
	SiteID         string    `json:"site_id"`
	EnvironmentID  string    `json:"environment_id"`
	Hostname       string    `json:"hostname"`
	Certificate    string    `json:"certificate"`
	Chain          string    `json:"chain"`
	NotAfter       time.Time `json:"not_after"`
}

type Beat struct {
	CertificateNotAfter time.Time `json:"certificate_not_after"`
	RenewAfter          time.Time `json:"renew_after"`
}

type Rejected struct {
	Status     int
	Code       string
	RetryAfter time.Duration
}

var (
	ErrUnreachable = errors.New("management service is unreachable")
	ErrIdentity    = errors.New("agent identity could not be read")
)

func (r *Rejected) Error() string {
	return fmt.Sprintf("management service rejected the request (status %d, code %s)", r.Status, r.Code)
}

func request() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, key)
	if err != nil {
		return nil, nil, err
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), nil
}

func (l Link) client(id *Identity) (*http.Client, error) {
	if l.Roots == nil {
		return nil, errors.New("no trusted root certificate for the management service")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: l.Roots, ServerName: l.ServerName}
	if id != nil {
		pair, err := tls.X509KeyPair(id.CertPEM, id.KeyPEM)
		if err != nil {
			return nil, errors.New("agent identity could not be read")
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	timeout := l.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, ForceAttemptHTTP2: false}}, nil
}

func (l Link) call(ctx context.Context, id *Identity, path string, in, out any, want int) error {
	return l.exchange(ctx, id, path, in, out, want, 256<<10)
}

func (l Link) SyncPolicy(ctx context.Context, id *Identity, report policysync.Report) (policysync.Assignment, error) {
	var out policysync.Assignment
	err := l.exchange(ctx, id, "/agent/v1/policy/sync", report, &out, http.StatusOK, 12<<20)
	return out, err
}

type Command struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	ExpiresAt time.Time       `json:"expires_at"`
}

type CommandResult struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Code   string `json:"code,omitempty"`
	Result any    `json:"result,omitempty"`
}

func (l Link) SyncCommands(ctx context.Context, id *Identity, results []CommandResult, wait time.Duration, limit int) ([]Command, error) {
	if results == nil {
		results = []CommandResult{}
	}
	seconds := int(wait / time.Second)
	if seconds < 0 {
		seconds = 0
	}
	if seconds > 25 {
		seconds = 25
	}
	patient := l
	patient.Timeout = time.Duration(seconds)*time.Second + 10*time.Second
	var out struct {
		Commands []Command `json:"commands"`
	}
	in := map[string]any{"results": results, "wait_seconds": seconds, "max": limit}
	if err := patient.exchange(ctx, id, "/agent/v1/commands/sync", in, &out, http.StatusOK, 4<<20); err != nil {
		return nil, err
	}
	return out.Commands, nil
}

func (l Link) SendSamples(ctx context.Context, id *Identity, batch []aisample.Sample) (aisample.Sampling, error) {
	if batch == nil {
		batch = []aisample.Sample{}
	}
	var out struct {
		Sampling aisample.Sampling `json:"sampling"`
	}
	if err := l.exchange(ctx, id, "/agent/v1/ai/samples", map[string]any{"samples": batch}, &out, http.StatusOK, 64<<10); err != nil {
		return aisample.Sampling{}, err
	}
	return out.Sampling, nil
}

func (l Link) Decide(ctx context.Context, id *Identity, in modelwire.Request) (modelwire.Reply, error) {
	if in.Samples == nil {
		in.Samples = []aisample.Sample{}
	}
	var out modelwire.Reply
	err := l.exchange(ctx, id, modelwire.Path, in, &out, http.StatusOK, 64<<10)
	return out, err
}

func (l Link) SendUsage(ctx context.Context, id *Identity, batch usagewire.Batch) (usagewire.Reply, error) {
	var out usagewire.Reply
	err := l.exchange(ctx, id, usagewire.Path, batch, &out, http.StatusOK, 64<<10)
	return out, err
}

func (l Link) SendEvents(ctx context.Context, id *Identity, events any) error {
	var out struct {
		Accepted   int64 `json:"accepted"`
		Duplicates int64 `json:"duplicates"`
	}
	return l.exchange(ctx, id, "/agent/v1/events", map[string]any{"events": events}, &out, http.StatusAccepted, 64<<10)
}

func (l Link) exchange(ctx context.Context, id *Identity, path string, in, out any, want int, limit int64) error {
	client, err := l.client(id)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return l.send(ctx, client, path, in, out, want, limit)
}

func (l Link) send(ctx context.Context, client *http.Client, path string, in, out any, want int, limit int64) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(l.Base, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return ErrUnreachable
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return errors.New("management service response could not be read")
	}
	if resp.StatusCode != want {
		var problem struct {
			Code string `json:"code"`
		}
		json.Unmarshal(data, &problem)
		refused := &Rejected{Status: resp.StatusCode, Code: problem.Code}
		if seconds, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && seconds > 0 && seconds <= 3600 {
			refused.RetryAfter = time.Duration(seconds) * time.Second
		}
		return refused
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("invalid management service response")
	}
	return nil
}

func (l Link) adopt(answer issued, keyPEM []byte, expect string) (*Identity, error) {
	certPEM := []byte(answer.Certificate)
	if answer.Chain != "" {
		certPEM = append(append(certPEM, '\n'), answer.Chain...)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("issued certificate does not match the generated key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, errors.New("issued certificate could not be read")
	}
	if answer.AgentID == "" || leaf.Subject.CommonName != answer.AgentID || expect != "" && answer.AgentID != expect {
		return nil, errors.New("issued certificate does not match the agent identity")
	}
	return &Identity{AgentID: answer.AgentID, OrganizationID: answer.OrganizationID, SiteID: answer.SiteID, EnvironmentID: answer.EnvironmentID, Hostname: answer.Hostname, NotAfter: leaf.NotAfter, CertPEM: certPEM, KeyPEM: keyPEM}, nil
}

func (l Link) obtain(ctx context.Context, path, field, credential, name, version string) (*Identity, error) {
	csr, key, err := request()
	if err != nil {
		return nil, err
	}
	var answer issued
	if err := l.call(ctx, nil, path, map[string]string{field: credential, "csr": string(csr), "name": name, "version": version}, &answer, http.StatusCreated); err != nil {
		return nil, err
	}
	return l.adopt(answer, key, "")
}

func (l Link) Enroll(ctx context.Context, code, name, version string) (*Identity, error) {
	return l.obtain(ctx, "/agent/v1/enroll", "code", code, name, version)
}

func (l Link) Join(ctx context.Context, token, name, version string) (*Identity, error) {
	return l.obtain(ctx, "/agent/v1/join", "token", token, name, version)
}

func (l Link) EnrollDemo(ctx context.Context, bootstrapCertPEM, bootstrapKeyPEM []byte, name, version string) (*Identity, error) {
	csr, key, err := request()
	if err != nil {
		return nil, err
	}
	var answer issued
	bootstrap := &Identity{CertPEM: bootstrapCertPEM, KeyPEM: bootstrapKeyPEM}
	if err := l.call(ctx, bootstrap, "/agent/v1/enroll-demo", map[string]string{"csr": string(csr), "name": name, "version": version}, &answer, http.StatusCreated); err != nil {
		return nil, err
	}
	return l.adopt(answer, key, "")
}

func (l Link) Renew(ctx context.Context, current *Identity) (*Identity, error) {
	csr, key, err := request()
	if err != nil {
		return nil, err
	}
	var answer issued
	if err := l.call(ctx, current, "/agent/v1/renew", map[string]string{"csr": string(csr)}, &answer, http.StatusCreated); err != nil {
		return nil, err
	}
	next, err := l.adopt(answer, key, current.AgentID)
	if err != nil {
		return nil, err
	}
	if next.OrganizationID == "" {
		next.OrganizationID, next.SiteID, next.EnvironmentID, next.Hostname = current.OrganizationID, current.SiteID, current.EnvironmentID, current.Hostname
	}
	return next, nil
}

func (l Link) Heartbeat(ctx context.Context, id *Identity, version, policyVersion, health string) (Beat, error) {
	var beat Beat
	err := l.call(ctx, id, "/agent/v1/heartbeat", map[string]string{"version": version, "policy_version": policyVersion, "health": health}, &beat, http.StatusOK)
	return beat, err
}

func write(path string, data []byte) error {
	temp := path + ".new"
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

func (id *Identity) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	meta, err := json.Marshal(id)
	if err != nil {
		return err
	}
	if err := write(filepath.Join(dir, "tls.key"), id.KeyPEM); err != nil {
		return err
	}
	if err := write(filepath.Join(dir, "tls.crt"), id.CertPEM); err != nil {
		return err
	}
	return write(filepath.Join(dir, "agent.json"), meta)
}

func Load(dir string) (*Identity, error) {
	meta, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(meta, &id); err != nil {
		return nil, errors.New("agent identity record is corrupt")
	}
	if id.CertPEM, err = os.ReadFile(filepath.Join(dir, "tls.crt")); err != nil {
		return nil, err
	}
	if id.KeyPEM, err = os.ReadFile(filepath.Join(dir, "tls.key")); err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(id.CertPEM, id.KeyPEM)
	if err != nil {
		return nil, errors.New("agent certificate and key do not match")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.Subject.CommonName != id.AgentID {
		return nil, errors.New("agent identity record does not match the certificate")
	}
	id.NotAfter = leaf.NotAfter
	return &id, nil
}
