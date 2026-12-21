package ociwaf

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/waf"
)

const (
	Provider = "oci_waf"

	apiBase     = "/20210930"
	callTimeout = 10 * time.Second
	maxBody     = 1 << 20
	listLimit   = 100
	maxPages    = 20
	maxPolicies = 50

	readHeaders  = "(request-target) host date"
	writeHeaders = "(request-target) host date x-content-sha256 content-type content-length"

	permList     = "read waf-network-address-list"
	permUpdate   = "use waf-network-address-list"
	permPolicy   = "read waf-policy"
	permFirewall = "inspect web-app-firewall"
	permWork     = "read waf-work-request"
)

var (
	regionShape      = regexp.MustCompile(`^[a-z]{2}-[a-z]+-[0-9]$`)
	compartmentShape = regexp.MustCompile(`^ocid1\.(compartment|tenancy)\.oc1\.\.[a-z0-9]{20,100}$`)
	listShape        = regexp.MustCompile(`^ocid1\.webappfirewallnetworkaddresslist\.oc1\.[a-z0-9-]{0,32}\.[a-z0-9]{20,100}$`)
	policyShape      = regexp.MustCompile(`^ocid1\.webappfirewallpolicy\.oc1\.[a-z0-9-]{0,32}\.[a-z0-9]{20,100}$`)
	tenancyShape     = regexp.MustCompile(`^ocid1\.tenancy\.oc1\.\.[a-z0-9]{20,100}$`)
	userShape        = regexp.MustCompile(`^ocid1\.user\.oc1\.\.[a-z0-9]{20,100}$`)
	printShape       = regexp.MustCompile(`^([0-9a-f]{2}:){15}[0-9a-f]{2}$`)
	workShape        = regexp.MustCompile(`^ocid1\.[a-z]*workrequest[a-z]*\.oc1\.[a-z0-9-]{0,32}\.[a-z0-9]{8,100}$`)
	pageShape        = regexp.MustCompile(`^[A-Za-z0-9+/=_.~-]{1,512}$`)
	hostTerm         = regexp.MustCompile(`^http\.request\.host\s*==\s*'([^']*)'$`)
	hostFoldTerm     = regexp.MustCompile(`^i_equals\(\s*http\.request\.host\s*,\s*'([^']*)'\s*\)$`)
	methodTerm       = regexp.MustCompile(`^http\.request\.method\s*==\s*'([^']*)'$`)
	pathTerm         = regexp.MustCompile(`^http\.request\.url\.path\s*==\s*'([^']*)'$`)
	listTerm         = regexp.MustCompile(`^address_in_network_address_list\(\s*connection\.source\.address\s*,\s*\[\s*'([^']*)'\s*\]\s*\)$`)
	settingSet       = []string{"region", "compartment_id", "network_address_list_id", "policy_id", "principal_ref"}
	modules          = []string{"requestAccessControl", "requestRateLimiting", "requestProtection", "responseAccessControl", "responseProtection"}
)

type connector struct {
	scope       waf.Scope
	deps        waf.Deps
	region      string
	compartment string
	list        string
	policy      string
	ref         string
	root        string
}

type principal struct {
	keyID string
	key   *rsa.PrivateKey
}

type addressList struct {
	etag        string
	compartment string
	kind        string
	state       string
	addresses   []string
}

func init() {
	waf.Register(Provider, New)
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != Provider {
		return nil, errors.New("provider ID must be oci_waf")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return nil, errors.New("the connector requires a network client, vault and clock")
	}
	if len(cfg.Settings) != len(settingSet) {
		return nil, errors.New("OCI WAF settings must be exactly region, compartment_id, network_address_list_id, policy_id, principal_ref")
	}
	for _, key := range settingSet {
		if _, ok := cfg.Settings[key]; !ok {
			return nil, fmt.Errorf("missing OCI WAF setting: %s", key)
		}
	}
	c := &connector{scope: cfg.Scope, deps: deps, region: cfg.Settings["region"], compartment: cfg.Settings["compartment_id"], list: cfg.Settings["network_address_list_id"], policy: cfg.Settings["policy_id"], ref: cfg.Settings["principal_ref"]}
	switch {
	case !regionShape.MatchString(c.region):
		return nil, errors.New("region format is invalid")
	case !compartmentShape.MatchString(c.compartment):
		return nil, errors.New("compartment_id must be a compartment or tenancy OCID")
	case !listShape.MatchString(c.list):
		return nil, errors.New("network_address_list_id must be a network address list OCID")
	case !policyShape.MatchString(c.policy):
		return nil, errors.New("policy_id must be a WAF policy OCID")
	case !waf.SecretRef(c.ref):
		return nil, errors.New("principal_ref can only be an agent vault reference")
	}
	c.root = "https://waf." + c.region + ".oci.oraclecloud.com"
	if deps.Endpoint != "" {
		parsed, err := url.Parse(deps.Endpoint)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.RawQuery != "" {
			return nil, errors.New("local endpoint is invalid")
		}
		c.root = strings.TrimRight(deps.Endpoint, "/")
	}
	return c, nil
}

func (c *connector) Provider() string {
	return Provider
}

func (c *connector) Account() string {
	return Provider + ":" + c.region + ":" + c.list
}

func (c *connector) Capabilities() waf.Capabilities {
	return waf.Capabilities{
		ReadMembership: true,
		Block:          true,
		Remove:         true,
		LocalExpiry:    true,
		RouteScope:     true,
		IPv4:           true,
		IPv6:           true,
		Limits: []waf.Limit{
			{Code: "MEMBER_LISTING_NOT_SUPPORTED", Detail: "A network address list carries no per-entry note or owner field; the entries that belong to us cannot be listed from the provider."},
			{Code: "PROVIDER_EXPIRY_NOT_SUPPORTED", Detail: "A network address list has no per-entry expiry time; expiry is tracked only locally."},
			{Code: "FULL_LIST_REPLACE", Detail: "Every change rewrites the whole address array with if-match; a second write is not accepted while the list is updating."},
			{Code: "REALM_OC1_ONLY", Detail: "Only oc1 (oraclecloud.com) regions are supported."},
			{Code: "OTHER_COMPARTMENTS_NOT_INSPECTED", Detail: "Whether policies in other compartments use the list cannot be inspected."},
		},
		Permissions: []string{permList, permUpdate, permPolicy, permFirewall, permWork},
	}
}

func (c *connector) principal(ctx context.Context) (principal, error) {
	raw, err := c.deps.Secrets.Resolve(ctx, c.ref)
	if err != nil {
		return principal{}, waf.Fail(waf.Auth, "SECRET_UNAVAILABLE")
	}
	invalid := waf.Fail(waf.Auth, "SECRET_INVALID")
	var secret struct {
		Tenancy     string `json:"tenancy"`
		User        string `json:"user"`
		Fingerprint string `json:"fingerprint"`
		PrivateKey  string `json:"private_key_pem"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&secret) != nil || !tenancyShape.MatchString(secret.Tenancy) || !userShape.MatchString(secret.User) || !printShape.MatchString(secret.Fingerprint) {
		return principal{}, invalid
	}
	block, _ := pem.Decode([]byte(secret.PrivateKey))
	if block == nil {
		return principal{}, invalid
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		if parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			key, _ = parsed.(*rsa.PrivateKey)
		}
	default:
		return principal{}, invalid
	}
	if err != nil || key == nil || key.N.BitLen() < 2048 {
		return principal{}, invalid
	}
	return principal{keyID: secret.Tenancy + "/" + secret.User + "/" + secret.Fingerprint, key: key}, nil
}

func transport(err error, write bool) error {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return waf.Fail(waf.Temporary, "CONNECT_FAILED")
	}
	if write {
		return waf.Fail(waf.Unknown, "RESPONSE_LOST")
	}
	return waf.Fail(waf.Temporary, "PROVIDER_UNREACHABLE")
}

func (c *connector) do(ctx context.Context, method, path string, body []byte, ifMatch string) (http.Header, []byte, error) {
	write := method != http.MethodGet
	who, err := c.principal(ctx)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var reader io.Reader
	if write {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.root+path, reader)
	if err != nil {
		return nil, nil, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	now := c.deps.Now()
	date := now.UTC().Format(http.TimeFormat)
	request.Header.Set("Date", date)
	request.Header.Set("Accept", "application/json")
	lines := []string{"(request-target): " + strings.ToLower(method) + " " + request.URL.RequestURI(), "host: " + request.URL.Host, "date: " + date}
	headers := readHeaders
	if write {
		sum := sha256.Sum256(body)
		digest := base64.StdEncoding.EncodeToString(sum[:])
		request.ContentLength = int64(len(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Content-Sha256", digest)
		if ifMatch != "" {
			request.Header.Set("If-Match", ifMatch)
		}
		lines = append(lines, "x-content-sha256: "+digest, "content-type: application/json", "content-length: "+strconv.Itoa(len(body)))
		headers = writeHeaders
	}
	hashed := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	signature, err := rsa.SignPKCS1v15(rand.Reader, who.key, crypto.SHA256, hashed[:])
	if err != nil {
		return nil, nil, waf.Fail(waf.Auth, "SECRET_INVALID")
	}
	request.Header.Set("Authorization", `Signature version="1",keyId="`+who.keyID+`",algorithm="rsa-sha256",headers="`+headers+`",signature="`+base64.StdEncoding.EncodeToString(signature)+`"`)
	response, err := c.deps.HTTP.Do(request)
	if err != nil {
		return nil, nil, transport(err, write)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		return nil, nil, transport(err, write)
	}
	if response.StatusCode >= 300 {
		var problem struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &problem)
		switch {
		case problem.Code == "LimitExceeded" || problem.Code == "QuotaExceeded":
			return nil, nil, waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
		case problem.Code == "IncorrectState":
			return nil, nil, waf.Fail(waf.Conflict, "LIST_BUSY")
		case response.StatusCode == http.StatusNotFound:
			return nil, nil, waf.Fail(waf.Rejected, "NOT_AUTHORIZED_OR_NOT_FOUND")
		}
		if failure := waf.FromHTTP(response.StatusCode, response.Header.Get("Retry-After"), now); failure != nil {
			return nil, nil, failure
		}
		return nil, nil, waf.Fail(waf.Temporary, "UNEXPECTED_STATUS")
	}
	if len(raw) > maxBody {
		return nil, nil, waf.Fail(waf.Temporary, "RESPONSE_TOO_LARGE")
	}
	return response.Header, raw, nil
}

func (c *connector) listPath() string {
	return apiBase + "/networkAddressLists/" + c.list
}

func (c *connector) fetch(ctx context.Context) (addressList, error) {
	header, raw, err := c.do(ctx, http.MethodGet, c.listPath(), nil, "")
	if err != nil {
		return addressList{}, err
	}
	var body struct {
		ID          *string  `json:"id"`
		Compartment *string  `json:"compartmentId"`
		State       *string  `json:"lifecycleState"`
		Kind        *string  `json:"type"`
		Addresses   []string `json:"addresses"`
	}
	if json.Unmarshal(raw, &body) != nil || body.ID == nil || *body.ID != c.list || body.Compartment == nil || body.State == nil || body.Kind == nil {
		return addressList{}, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	return addressList{etag: header.Get("etag"), compartment: *body.Compartment, kind: *body.Kind, state: *body.State, addresses: body.Addresses}, nil
}

func (c *connector) getList(ctx context.Context) (addressList, error) {
	list, err := c.fetch(ctx)
	switch {
	case err != nil:
		return addressList{}, err
	case list.compartment != c.compartment:
		return addressList{}, waf.Fail(waf.Rejected, "COMPARTMENT_MISMATCH")
	case list.kind != "ADDRESSES":
		return addressList{}, waf.Fail(waf.Rejected, "LIST_TYPE_UNSUPPORTED")
	case list.state != "ACTIVE" && list.state != "UPDATING":
		return addressList{}, waf.Fail(waf.Rejected, "LIST_NOT_ACTIVE")
	}
	return list, nil
}

func (c *connector) putList(ctx context.Context, etag string, addresses []string) (string, error) {
	if etag == "" {
		return "", waf.Fail(waf.Temporary, "ETAG_MISSING")
	}
	body, err := json.Marshal(map[string]any{"type": "ADDRESSES", "addresses": addresses})
	if err != nil {
		return "", waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	header, _, err := c.do(ctx, http.MethodPut, c.listPath(), body, etag)
	if err != nil {
		return "", err
	}
	if id := header.Get("opc-work-request-id"); workShape.MatchString(id) {
		return id, nil
	}
	return "", nil
}

func (c *connector) work(ctx context.Context, id string) (string, error) {
	_, raw, err := c.do(ctx, http.MethodGet, apiBase+"/workRequests/"+id, nil, "")
	if err != nil {
		return "", err
	}
	var body struct {
		Status *string `json:"status"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Status == nil {
		return "", waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	return *body.Status, nil
}

func running(state string) bool {
	return state == "ACCEPTED" || state == "IN_PROGRESS" || state == "CANCELING"
}

func canon(entry string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(entry); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	parsed, err := netip.ParsePrefix(entry)
	if err != nil {
		return netip.Prefix{}, false
	}
	addr, bits := parsed.Addr(), parsed.Bits()
	if addr.Is4In6() && bits >= 96 {
		addr, bits = addr.Unmap(), bits-96
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func locate(entries []string, ip netip.Addr) (string, bool, bool) {
	ip = ip.Unmap()
	exact, found, wider := "", false, false
	for _, entry := range entries {
		prefix, ok := canon(entry)
		if !ok || !prefix.Contains(ip) {
			continue
		}
		if prefix.Bits() == ip.BitLen() {
			if !found {
				exact, found = entry, true
			}
		} else {
			wider = true
		}
	}
	return exact, found, wider
}

func (c *connector) check(member waf.Member) error {
	if member.Validate() != nil {
		return waf.Fail(waf.Rejected, "MEMBER_INVALID")
	}
	if member.Scope != c.scope {
		return waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	return nil
}

func (c *connector) settle(ctx context.Context, member waf.Member, workID, ref string, adding bool) (waf.Status, error) {
	accepted := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: ref, Evidence: waf.EvidenceAccepted, Operation: workID}
	if workID != "" {
		state, err := c.work(ctx, workID)
		switch {
		case err != nil || running(state):
			return accepted, nil
		case state != "SUCCEEDED":
			return waf.Status{}, waf.Fail(waf.Temporary, "WORK_REQUEST_FAILED")
		}
	}
	after, err := c.getList(ctx)
	if err != nil || after.state != "ACTIVE" {
		return accepted, nil
	}
	stored, found, _ := locate(after.addresses, member.IP)
	now := c.deps.Now()
	switch {
	case adding && found:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: stored, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case !adding && !found:
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: now}, nil
	}
	return waf.Status{}, waf.Fail(waf.Conflict, "LIST_CHANGED")
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.check(member); err != nil {
		return waf.Status{}, err
	}
	now := c.deps.Now()
	if !member.ExpiresAt.After(now) {
		return waf.Status{}, waf.Fail(waf.Rejected, "MEMBER_EXPIRED")
	}
	list, err := c.getList(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	exact, found, wider := locate(list.addresses, member.IP)
	switch {
	case found && member.Claimed && list.state == "UPDATING":
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: exact, Evidence: waf.EvidenceAccepted, Operation: member.Pending}, nil
	case found && member.Claimed:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: exact, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case found || wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, RemoteRef: exact, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case list.state != "ACTIVE":
		return waf.Status{}, waf.Fail(waf.Conflict, "LIST_BUSY")
	}
	value := waf.Prefix(member.IP)
	addresses := make([]string, 0, len(list.addresses)+1)
	addresses = append(append(addresses, list.addresses...), value)
	workID, err := c.putList(ctx, list.etag, addresses)
	if err != nil {
		return waf.Status{}, err
	}
	return c.settle(ctx, member, workID, value, true)
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.check(member); err != nil {
		return waf.Status{}, err
	}
	owner := waf.OwnerUnknown
	if member.Claimed {
		owner = waf.OwnerOurs
	}
	if workShape.MatchString(member.Pending) {
		state, err := c.work(ctx, member.Pending)
		switch {
		case err == nil && running(state):
			return waf.Status{Presence: waf.Pending, Owner: owner, RemoteRef: member.RemoteRef, Evidence: waf.EvidenceAccepted, Operation: member.Pending}, nil
		case err != nil && waf.CodeOf(err) != "NOT_AUTHORIZED_OR_NOT_FOUND":
			return waf.Status{}, err
		}
	}
	list, err := c.getList(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	now := c.deps.Now()
	exact, found, wider := locate(list.addresses, member.IP)
	switch {
	case list.state != "ACTIVE":
		return waf.Status{Presence: waf.Pending, Owner: owner, RemoteRef: exact, Evidence: waf.EvidenceAccepted, Operation: member.Pending}, nil
	case found:
		return waf.Status{Presence: waf.Present, Owner: owner, RemoteRef: exact, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	}
	return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
}

func (c *connector) Remove(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.check(member); err != nil {
		return waf.Status{}, err
	}
	list, err := c.getList(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	now := c.deps.Now()
	exact, found, wider := locate(list.addresses, member.IP)
	switch {
	case !found && wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case !found && member.Claimed && list.state != "ACTIVE":
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted, Operation: member.Pending}, nil
	case !found:
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: now}, nil
	case !member.Claimed:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, RemoteRef: exact, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case list.state != "ACTIVE":
		return waf.Status{}, waf.Fail(waf.Conflict, "LIST_BUSY")
	}
	own := netip.MustParsePrefix(waf.Prefix(member.IP))
	addresses := make([]string, 0, len(list.addresses))
	for _, entry := range list.addresses {
		if prefix, ok := canon(entry); ok && prefix == own {
			continue
		}
		addresses = append(addresses, entry)
	}
	workID, err := c.putList(ctx, list.etag, addresses)
	if err != nil {
		return waf.Status{}, err
	}
	return c.settle(ctx, member, workID, exact, false)
}

func (c *connector) Members(context.Context) ([]waf.Remote, error) {
	return nil, waf.Fail(waf.Unsupported, "MEMBER_LISTING_NOT_SUPPORTED")
}

func (c *connector) Preview(operation string, member waf.Member) ([]waf.Step, error) {
	if err := c.check(member); err != nil {
		return nil, err
	}
	step := func(method, path string, body any, note string) waf.Step {
		headers := map[string]string{"Authorization": `Signature version="1",keyId="{tenancy}/{user}/{fingerprint}",algorithm="rsa-sha256",headers="` + readHeaders + `",signature="{signature}"`, "date": "{RFC 1123 date}"}
		if method == http.MethodPut {
			headers["Authorization"] = `Signature version="1",keyId="{tenancy}/{user}/{fingerprint}",algorithm="rsa-sha256",headers="` + writeHeaders + `",signature="{signature}"`
			headers["if-match"] = "{etag as read}"
			headers["content-type"] = "application/json"
			headers["x-content-sha256"] = "{body SHA-256 digest}"
		}
		return waf.Step{Operation: operation, Method: method, URL: c.root + path, Headers: waf.Mask(headers), Body: body, Note: note}
	}
	value := waf.Prefix(member.IP)
	read := step(http.MethodGet, c.listPath(), nil, "The list, etag and lifecycle state are read.")
	poll := step(http.MethodGet, apiBase+"/workRequests/{opc-work-request-id}", nil, "Polled until the work request is SUCCEEDED.")
	verify := step(http.MethodGet, c.listPath(), nil, "Membership is read again while the list is ACTIVE.")
	switch operation {
	case waf.OpStatus:
		return []waf.Step{read}, nil
	case waf.OpAdd:
		body := map[string]any{"type": "ADDRESSES", "addresses": []string{"{existing addresses in the same order}", value}}
		return []waf.Step{read, step(http.MethodPut, c.listPath(), body, "The whole array is written with if-match; on a 412 response the operation is rerun from the start."), poll, verify}, nil
	case waf.OpRemove:
		body := map[string]any{"type": "ADDRESSES", "addresses": []string{"{existing addresses, " + value + " excluded}"}}
		return []waf.Step{read, step(http.MethodPut, c.listPath(), body, "Only our own single entry is removed; customer entries and the order are kept."), poll, verify}, nil
	}
	return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
}

func (c *connector) bound(condition string, scope waf.Scope) bool {
	if strings.ContainsAny(condition, "|!`") {
		return false
	}
	host, method, path, list := false, false, false, false
	terms := strings.Split(condition, "&&")
	for _, term := range terms {
		term = strings.TrimSpace(term)
		if match := hostTerm.FindStringSubmatch(term); match != nil && !host && match[1] == scope.Host {
			host = true
		} else if match := hostFoldTerm.FindStringSubmatch(term); match != nil && !host && strings.EqualFold(match[1], scope.Host) {
			host = true
		} else if match := methodTerm.FindStringSubmatch(term); match != nil && !method && match[1] == scope.Method {
			method = true
		} else if match := pathTerm.FindStringSubmatch(term); match != nil && !path && match[1] == scope.Path {
			path = true
		} else if match := listTerm.FindStringSubmatch(term); match != nil && !list && match[1] == c.list {
			list = true
		} else {
			return false
		}
	}
	return len(terms) == 4 && host && method && path && list
}

type policyRule struct {
	Name       string `json:"name"`
	ActionName string `json:"actionName"`
	Condition  string `json:"condition"`
	Language   string `json:"conditionLanguage"`
}

func (c *connector) collect(ctx context.Context, path string, query url.Values) ([]map[string]string, error) {
	items := []map[string]string{}
	for range maxPages {
		header, raw, err := c.do(ctx, http.MethodGet, path+"?"+query.Encode(), nil, "")
		if err != nil {
			return nil, err
		}
		var body struct {
			Items *[]struct {
				ID     string `json:"id"`
				State  string `json:"lifecycleState"`
				Policy string `json:"webAppFirewallPolicyId"`
			} `json:"items"`
		}
		if json.Unmarshal(raw, &body) != nil || body.Items == nil {
			return nil, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		for _, item := range *body.Items {
			items = append(items, map[string]string{"id": item.ID, "state": item.State, "policy": item.Policy})
		}
		next := header.Get("opc-next-page")
		if next == "" {
			return items, nil
		}
		if !pageShape.MatchString(next) {
			return nil, waf.Fail(waf.Temporary, "PARTIAL_READ")
		}
		query.Set("page", next)
	}
	return nil, waf.Fail(waf.Temporary, "PARTIAL_READ")
}

func (c *connector) Test(ctx context.Context, scope waf.Scope) (waf.Report, error) {
	if scope != c.scope {
		return waf.Report{}, waf.Fail(waf.Rejected, "SCOPE_MISMATCH")
	}
	report := waf.Report{Granted: []string{}, Missing: []string{}, ScopeIssues: []waf.Limit{}, Capabilities: c.Capabilities(), CheckedAt: c.deps.Now()}
	issue := func(code, detail string) {
		report.ScopeIssues = append(report.ScopeIssues, waf.Limit{Code: code, Detail: detail})
	}
	first := true
	settle := func(permission string, err error) (bool, error) {
		initial := first
		first = false
		switch {
		case err == nil:
			report.Reachable, report.Authorized = true, true
			report.Granted = append(report.Granted, permission)
			return true, nil
		case waf.CodeOf(err) == "CONNECT_FAILED" || waf.CodeOf(err) == "PROVIDER_UNREACHABLE":
			return false, nil
		case waf.KindOf(err) == waf.Auth && strings.HasPrefix(waf.CodeOf(err), "SECRET_"):
			return false, err
		case waf.KindOf(err) == waf.Auth && initial:
			report.Reachable = true
			return false, nil
		case waf.KindOf(err) == waf.Auth || waf.CodeOf(err) == "NOT_AUTHORIZED_OR_NOT_FOUND":
			report.Reachable = true
			report.Authorized = report.Authorized || waf.CodeOf(err) == "NOT_AUTHORIZED_OR_NOT_FOUND"
			report.Missing = append(report.Missing, permission)
			issue("SCOPE_NOT_VERIFIABLE", "The resource could not be read or a permission is missing; the rule binding could not be proven.")
			return false, nil
		}
		return false, err
	}
	list, err := c.fetch(ctx)
	if ok, fatal := settle(permList, err); !ok {
		return report, fatal
	}
	if list.compartment != c.compartment {
		issue("COMPARTMENT_MISMATCH", "The network address list is not in the configured compartment.")
	}
	if list.kind != "ADDRESSES" {
		issue("LIST_TYPE_UNSUPPORTED", "The list is not of type ADDRESSES.")
	}
	if list.state != "ACTIVE" {
		issue("LIST_NOT_ACTIVE", "The network address list is not in the ACTIVE state.")
	}
	_, raw, err := c.do(ctx, http.MethodGet, apiBase+"/webAppFirewallPolicies/"+c.policy, nil, "")
	if ok, fatal := settle(permPolicy, err); !ok {
		return report, fatal
	}
	var policy struct {
		State   *string `json:"lifecycleState"`
		Actions []struct {
			Name string `json:"name"`
			Type string `json:"type"`
			Code int    `json:"code"`
		} `json:"actions"`
	}
	var sections map[string]json.RawMessage
	if json.Unmarshal(raw, &policy) != nil || json.Unmarshal(raw, &sections) != nil || policy.State == nil {
		return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	if *policy.State != "ACTIVE" {
		issue("POLICY_NOT_ACTIVE", "The WAF policy is not in the ACTIVE state.")
	}
	var own *policyRule
	references := 0
	for _, module := range modules {
		section, present := sections[module]
		if !present || string(section) == "null" {
			continue
		}
		var body struct {
			Rules []policyRule `json:"rules"`
		}
		if json.Unmarshal(section, &body) != nil {
			return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		for i := range body.Rules {
			if !strings.Contains(body.Rules[i].Condition, c.list) {
				continue
			}
			references++
			if module == "requestAccessControl" && own == nil {
				own = &body.Rules[i]
			}
		}
	}
	switch {
	case own == nil && references == 0:
		issue("RULE_NOT_BOUND", "The policy has no access control rule using this list.")
	case own == nil || references > 1:
		issue("LIST_SHARED_WITH_OTHER_RULES", "The list is also used by other rules in the same policy.")
	}
	if own != nil {
		blocks := false
		for _, action := range policy.Actions {
			if action.Name == own.ActionName {
				blocks = action.Type == "RETURN_HTTP_RESPONSE" && action.Code >= 400
			}
		}
		if !blocks {
			issue("RULE_ACTION_NOT_BLOCK", "The rule's action is not a RETURN_HTTP_RESPONSE returning 4xx or 5xx.")
		}
		if (own.Language != "" && own.Language != "JMESPATH") || !c.bound(own.Condition, scope) {
			issue("RULE_SCOPE_MISMATCH", "The rule condition is not limited to exactly this list, hostname, method and path.")
		}
	}
	policies, err := c.collect(ctx, apiBase+"/webAppFirewallPolicies", url.Values{"compartmentId": {c.compartment}, "limit": {strconv.Itoa(listLimit)}})
	if ok, fatal := settle(permPolicy, err); !ok {
		return report, fatal
	}
	inspected := 0
	for _, other := range policies {
		if other["id"] == c.policy || other["state"] == "DELETED" || !policyShape.MatchString(other["id"]) {
			continue
		}
		if inspected++; inspected > maxPolicies {
			issue("OTHER_POLICIES_NOT_INSPECTED", "There are too many policies in the compartment; it could not be proven that no other rule uses the list.")
			break
		}
		_, body, err := c.do(ctx, http.MethodGet, apiBase+"/webAppFirewallPolicies/"+other["id"], nil, "")
		if err != nil {
			if _, fatal := settle(permPolicy, err); fatal != nil {
				return report, fatal
			}
			return report, nil
		}
		if bytes.Contains(body, []byte(c.list)) {
			issue("LIST_SHARED_WITH_OTHER_RULES", "The list is also used in another policy in the compartment.")
		}
	}
	firewalls, err := c.collect(ctx, apiBase+"/webAppFirewalls", url.Values{"compartmentId": {c.compartment}, "webAppFirewallPolicyId": {c.policy}, "limit": {strconv.Itoa(listLimit)}})
	if ok, fatal := settle(permFirewall, err); !ok {
		return report, fatal
	}
	attached := false
	for _, firewall := range firewalls {
		attached = attached || (firewall["policy"] == c.policy && firewall["state"] == "ACTIVE")
	}
	if !attached {
		issue("POLICY_NOT_ATTACHED", "The policy is not attached to an active firewall in this compartment.")
	}
	report.Granted = dedupe(report.Granted)
	report.ScopeOK = len(report.ScopeIssues) == 0 && len(report.Missing) == 0
	return report, nil
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	out := values[:0]
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}
