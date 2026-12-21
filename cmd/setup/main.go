package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"wafcore/internal/localpki"
	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

const (
	appID      = 65532
	postgresID = 70
	valkeyUID  = 999
	valkeyGID  = 1000
	nginxID    = 101
	apacheID   = 82
)

type chowner func(path string, uid, gid int) error

type entry struct {
	name string
	data []byte
}

type consumer struct {
	name    string
	uid     int
	gid     int
	public  bool
	entries []entry
}

type store struct {
	root        string
	chown       chowner
	now         time.Time
	providerKey string
}

var testRoles = []string{"decider", "manager", "stranger", "limited"}

func (s store) master(name string) string {
	return filepath.Join(s.root, "_master", name)
}

func writeFile(path string, data []byte, mode fs.FileMode) (bool, error) {
	current, err := os.ReadFile(path)
	if err == nil && bytes.Equal(current, data) {
		return false, os.Chmod(path, mode)
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return false, err
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return false, err
	}
	if err := temp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(name, mode); err != nil {
		return false, err
	}
	return true, os.Rename(name, path)
}

func (s store) ensureMaster(name string, create func() ([]byte, error)) ([]byte, error) {
	path := s.master(name)
	data, err := os.ReadFile(path)
	if err == nil && len(data) > 0 {
		return data, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	data, err = create()
	if err != nil {
		return nil, err
	}
	if _, err := writeFile(path, data, 0o400); err != nil {
		return nil, err
	}
	return data, nil
}

func (s store) secret(name string) ([]byte, error) {
	return s.ensureMaster(name, func() ([]byte, error) {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		return []byte(base64.RawURLEncoding.EncodeToString(raw)), nil
	})
}

func (s store) authority() (*localpki.Authority, error) {
	return s.namedAuthority("ca", "Local Setup Root Certificate")
}

func (s store) namedAuthority(name, title string) (*localpki.Authority, error) {
	certPath := s.master(name + ".crt")
	keyPath := s.master(name + ".key")
	cert, certErr := os.ReadFile(certPath)
	key, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		return localpki.LoadAuthority(cert, key)
	}
	if !errors.Is(certErr, fs.ErrNotExist) && certErr != nil {
		return nil, certErr
	}
	if !errors.Is(keyErr, fs.ErrNotExist) && keyErr != nil {
		return nil, keyErr
	}
	if certErr == nil || keyErr == nil {
		return nil, errors.New("root certificate record is incomplete, manual inspection required")
	}
	ca, err := localpki.NewAuthority(title, s.now)
	if err != nil {
		return nil, err
	}
	if _, err := writeFile(keyPath, ca.KeyPEM, 0o400); err != nil {
		return nil, err
	}
	if _, err := writeFile(certPath, ca.CertPEM, 0o400); err != nil {
		return nil, err
	}
	return ca, nil
}

func (s store) leaf(ca *localpki.Authority, name string, spec localpki.LeafSpec) (*localpki.Leaf, error) {
	certPath := s.master(name + ".crt")
	keyPath := s.master(name + ".key")
	cert, certErr := os.ReadFile(certPath)
	key, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		current := &localpki.Leaf{CertPEM: cert, KeyPEM: key}
		if ca.Satisfies(current, spec, s.now) {
			return current, nil
		}
	}
	leaf, err := ca.Issue(spec, s.now)
	if err != nil {
		return nil, err
	}
	if _, err := writeFile(keyPath, leaf.KeyPEM, 0o400); err != nil {
		return nil, err
	}
	if _, err := writeFile(certPath, leaf.CertPEM, 0o400); err != nil {
		return nil, err
	}
	return leaf, nil
}

func (s store) place(c consumer) error {
	dir := filepath.Join(s.root, c.name)
	fileMode, dirMode := fs.FileMode(0o400), fs.FileMode(0o500)
	if c.public {
		fileMode, dirMode = 0o444, 0o555
	}
	files := map[string]bool{}
	dirs := map[string]bool{dir: true}
	for _, item := range c.entries {
		path := filepath.Join(dir, filepath.FromSlash(item.name))
		files[path] = true
		for parent := filepath.Dir(path); parent != dir && len(parent) > len(dir); parent = filepath.Dir(parent) {
			dirs[parent] = true
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	stale := []string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if !dirs[path] {
				stale = append(stale, path)
				return filepath.SkipDir
			}
			return os.Chmod(path, 0o700)
		}
		if !files[path] {
			stale = append(stale, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, path := range stale {
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	for path := range dirs {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
	}
	for _, item := range c.entries {
		path := filepath.Join(dir, filepath.FromSlash(item.name))
		if _, err := writeFile(path, item.data, fileMode); err != nil {
			return err
		}
		if err := s.chown(path, c.uid, c.gid); err != nil {
			return err
		}
	}
	ordered := make([]string, 0, len(dirs))
	for path := range dirs {
		ordered = append(ordered, path)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ordered)))
	for _, path := range ordered {
		if err := s.chown(path, c.uid, c.gid); err != nil {
			return err
		}
		if err := os.Chmod(path, dirMode); err != nil {
			return err
		}
	}
	return nil
}

func (s store) signingKey() (ed25519.PrivateKey, error) {
	data, err := s.ensureMaster("policy_signing.key", func() ([]byte, error) {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return policy.EncodePrivateKey(private), nil
	})
	if err != nil {
		return nil, err
	}
	return policy.DecodePrivateKey(data)
}

func generate(s store, withTest bool, out io.Writer) error {
	if err := os.MkdirAll(filepath.Join(s.root, "_master"), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.root, 0o711); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(s.root, "_master"), 0o700); err != nil {
		return err
	}
	ca, err := s.authority()
	if err != nil {
		return err
	}
	texts := map[string][]byte{}
	agentCA, err := s.namedAuthority("agent_ca", "Agent Identity Certificate")
	if err != nil {
		return err
	}
	entryCA, err := s.namedAuthority("entry_ca", "Agent Entry Listener Certificate")
	if err != nil {
		return err
	}
	entryListener, err := s.leaf(entryCA, "entry-server", localpki.LeafSpec{CommonName: "agent-entry", DNSNames: []string{"agent", "agent2"}, Server: true})
	if err != nil {
		return err
	}
	for _, name := range []string{"pg_superuser_password", "pg_owner_password", "pg_app_password", "redis_password", "control_mfa_key", "control_setup_token", "agent_session_key", "clickhouse_writer_password", "clickhouse_reader_password"} {
		value, err := s.secret(name)
		if err != nil {
			return err
		}
		texts[name] = value
	}
	loopback := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	specs := map[string]localpki.LeafSpec{
		"shop-server":    {CommonName: "shop", DNSNames: []string{"shop"}, Server: true},
		"control-server": {CommonName: "control", DNSNames: []string{"control", "localhost"}, IPs: loopback, Server: true},
		"agent-client":   {CommonName: "agent", Client: true},
		"gateway-server": {CommonName: "gateway", DNSNames: []string{"agent", "agent2", "localhost", "shop.example.com"}, IPs: loopback, Server: true},
		"nginx-front":    {CommonName: "nginx-front", DNSNames: []string{"nginx", "localhost", "shop.example.com"}, IPs: loopback, Server: true},
		"nginx-client":   {CommonName: "nginx", Client: true},
		"apache-front":   {CommonName: "apache-front", DNSNames: []string{"apache", "localhost", "shop.example.com"}, IPs: loopback, Server: true},
		"apache-client":  {CommonName: "apache", Client: true},
		"adapter-server": {CommonName: "adapter-server", DNSNames: []string{"adapter", "localhost", "shop.example.com"}, IPs: loopback, Server: true},
		"adapter-client": {CommonName: "adapter", Client: true},
		"worker-server":  {CommonName: "worker", DNSNames: []string{"worker", "labworker", "labworker2", "localhost"}, IPs: loopback, Server: true},
		"web-server":     {CommonName: "web", DNSNames: []string{"web", "localhost"}, IPs: loopback, Server: true},
	}
	if withTest {
		specs["tester-client"] = localpki.LeafSpec{CommonName: "tester", Client: true}
		specs["wafsim-server"] = localpki.LeafSpec{CommonName: "wafsim", DNSNames: []string{"wafsim", "wafsim.test"}, Server: true}
		specs["aisim-server"] = localpki.LeafSpec{CommonName: "aisim", DNSNames: []string{"aisim", "inference.celeris.ai"}, Server: true}
		specs["hooksim-server"] = localpki.LeafSpec{CommonName: "hooksim", DNSNames: []string{"hooksim"}, Server: true}
		for _, role := range testRoles {
			specs["tester-"+role] = localpki.LeafSpec{CommonName: "tester-" + role, Client: true}
		}
	}
	leaves := map[string]*localpki.Leaf{}
	for name, spec := range specs {
		leaf, err := s.leaf(ca, name, spec)
		if err != nil {
			return err
		}
		leaves[name] = leaf
	}
	tlsEntries := func(name string) []entry {
		return []entry{{"tls.crt", leaves[name].CertPEM}, {"tls.key", leaves[name].KeyPEM}, {"ca.crt", ca.CertPEM}}
	}
	nested := func(prefix string, items []entry) []entry {
		out := make([]entry, 0, len(items))
		for _, item := range items {
			out = append(out, entry{prefix + "/" + item.name, item.data})
		}
		return out
	}
	signing, err := s.signingKey()
	if err != nil {
		return err
	}
	bundle, err := starter.Bundle()
	if err != nil {
		return err
	}
	envelope, err := policy.Sign(signing, bundle)
	if err != nil {
		return err
	}
	agentEntries := append(nested("gateway", tlsEntries("gateway-server")), nested("origin", tlsEntries("agent-client"))...)
	agentEntries = append(agentEntries,
		entry{"entry/tls.crt", entryListener.CertPEM},
		entry{"entry/tls.key", entryListener.KeyPEM},
		entry{"entry/ca.crt", ca.CertPEM},
		entry{"control/ca.crt", ca.CertPEM},
		entry{"state/redis_password", texts["redis_password"]},
		entry{"session/hmac.key", texts["agent_session_key"]},
		entry{"policy/signing.pub", policy.EncodePublicKey(signing.Public().(ed25519.PublicKey))},
		entry{"policy/starter.bundle.json", envelope},
	)
	consumers := []consumer{
		{name: "public", public: true, entries: []entry{{"ca.crt", ca.CertPEM}}},
		{name: "postgres", uid: postgresID, gid: postgresID, entries: []entry{{"superuser_password", texts["pg_superuser_password"]}}},
		{name: "migrate", uid: appID, gid: appID, entries: []entry{
			{"superuser_password", texts["pg_superuser_password"]},
			{"owner_password", texts["pg_owner_password"]},
			{"app_password", texts["pg_app_password"]},
		}},
		{name: "control", uid: appID, gid: appID, entries: append(tlsEntries("control-server"),
			entry{"app_password", texts["pg_app_password"]},
			entry{"policy_signing.key", policy.EncodePrivateKey(signing)},
			entry{"mfa.key", texts["control_mfa_key"]},
			entry{"setup_token", texts["control_setup_token"]},
			entry{"agent_ca.crt", agentCA.CertPEM},
			entry{"agent_ca.key", agentCA.KeyPEM},
			entry{"clickhouse_password", texts["clickhouse_writer_password"]},
			entry{"clickhouse_reader_password", texts["clickhouse_reader_password"]},
		)},
		{name: "agent", uid: appID, gid: appID, entries: agentEntries},
		{name: "adapter", uid: appID, gid: appID, entries: append(append(
			nested("server", tlsEntries("adapter-server")),
			nested("decision", tlsEntries("adapter-client"))...),
			nested("origin", tlsEntries("adapter-client"))...,
		)},
		{name: "nginx", uid: nginxID, gid: nginxID, entries: []entry{
			{"front/tls.crt", leaves["nginx-front"].CertPEM},
			{"front/tls.key", leaves["nginx-front"].KeyPEM},
			{"upstream/tls.crt", leaves["nginx-client"].CertPEM},
			{"upstream/tls.key", leaves["nginx-client"].KeyPEM},
			{"upstream/ca.crt", append(append([]byte{}, ca.CertPEM...), entryCA.CertPEM...)},
			{"upstream/agents-ca.crt", entryCA.CertPEM},
		}},
		{name: "apache", uid: apacheID, gid: apacheID, entries: []entry{
			{"front/tls.crt", leaves["apache-front"].CertPEM},
			{"front/tls.key", leaves["apache-front"].KeyPEM},
			{"upstream/client.pem", append(append([]byte{}, leaves["apache-client"].CertPEM...), leaves["apache-client"].KeyPEM...)},
			{"upstream/ca.crt", ca.CertPEM},
			{"upstream/agents-ca.crt", entryCA.CertPEM},
		}},
		{name: "redis", uid: valkeyUID, gid: valkeyGID, entries: []entry{{"auth.conf", append(append([]byte("requirepass "), texts["redis_password"]...), '\n')}}},
		{name: "shop", uid: appID, gid: appID, entries: tlsEntries("shop-server")},
		{name: "worker", uid: appID, gid: appID, entries: append(nested("server", tlsEntries("worker-server")), entry{"state/redis_password", texts["redis_password"]})},
		{name: "web", uid: appID, gid: appID, entries: tlsEntries("web-server")},
	}
	if s.providerKey != "" {
		for index := range consumers {
			if consumers[index].name == "control" {
				consumers[index].entries = append(consumers[index].entries, entry{"celeris_api_key", []byte(s.providerKey + "\n")})
			}
		}
	}
	if withTest {
		testerEntries := append(tlsEntries("tester-client"),
			entry{"app_password", texts["pg_app_password"]},
			entry{"redis_password", texts["redis_password"]},
		)
		for _, role := range testRoles {
			testerEntries = append(testerEntries, nested("identities/"+role, tlsEntries("tester-"+role))...)
		}
		testerEntries = append(testerEntries, nested("sim", tlsEntries("wafsim-server"))...)
		modelKey, err := s.secret("aisim_api_key")
		if err != nil {
			return err
		}
		testerEntries = append(testerEntries, nested("aisim", tlsEntries("aisim-server"))...)
		testerEntries = append(testerEntries, entry{"aisim/api_key", modelKey})
		testerEntries = append(testerEntries, nested("hooksim", tlsEntries("hooksim-server"))...)
		for index := range consumers {
			if consumers[index].name == "control" {
				consumers[index].entries = append(consumers[index].entries, entry{"test/celeris_api_key", modelKey})
			}
		}
		consumers = append(consumers, consumer{name: "tester", entries: testerEntries})
	}
	for _, c := range consumers {
		if err := s.place(c); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "local secrets and certificates are ready, consumers %d\n", len(consumers))
	return nil
}

type record struct {
	Path   string `json:"path"`
	Dir    bool   `json:"dir"`
	Mode   string `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	SHA256 string `json:"sha256,omitempty"`
}

func audit(root string, out io.Writer) error {
	records := []record{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		item := record{Path: filepath.ToSlash(rel), Dir: d.IsDir(), Mode: fmt.Sprintf("%04o", info.Mode().Perm())}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			item.UID, item.GID = int(stat.Uid), int(stat.Gid)
		}
		if !d.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			item.SHA256 = hex.EncodeToString(sum[:])
		}
		records = append(records, item)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Path < records[j].Path })
	enc := json.NewEncoder(out)
	for _, item := range records {
		if err := enc.Encode(item); err != nil {
			return err
		}
	}
	return nil
}

func usableKey(key string) bool {
	if len(key) < 8 || len(key) > 256 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] <= ' ' || key[i] > '~' {
			return false
		}
	}
	return true
}

func run(args []string, root string, withTest bool, chown chowner, out io.Writer) error {
	return runWith(args, root, withTest, chown, out, "")
}

func runWith(args []string, root string, withTest bool, chown chowner, out io.Writer, providerKey string) error {
	if len(args) != 1 {
		return errors.New("usage: setup generate|audit|export-ca")
	}
	switch args[0] {
	case "generate":
		if providerKey != "" && !usableKey(providerKey) {
			return errors.New("CELERIS_API_KEY is not a usable key: 8 to 256 visible characters without spaces are expected")
		}
		return generate(store{root: root, chown: chown, now: time.Now(), providerKey: providerKey}, withTest, out)
	case "audit":
		return audit(root, out)
	case "export-ca":
		data, err := os.ReadFile(filepath.Join(root, "public", "ca.crt"))
		if err != nil {
			return errors.New("root certificate has not been generated yet")
		}
		_, err = out.Write(data)
		return err
	}
	return errors.New("unknown command")
}

func main() {
	root := os.Getenv("SETUP_DIR")
	if root == "" {
		root = "/secrets"
	}
	if err := runWith(os.Args[1:], root, os.Getenv("SETUP_WITH_TEST") == "1", os.Chown, os.Stdout, strings.TrimSpace(os.Getenv("CELERIS_API_KEY"))); err != nil {
		fmt.Fprintln(os.Stderr, "setup error:", err)
		os.Exit(1)
	}
}
