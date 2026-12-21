package akamai

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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
	Provider = "akamai_client_lists"

	listBase           = "/client-list/v1"
	appsecBase         = "/appsec/v1"
	callTimeout        = 10 * time.Second
	maxBody            = 1 << 20
	maxSigned          = 131072
	maxConfigs         = 50
	maxRules           = 200
	activationEstimate = 10 * time.Minute
	stampForm          = "20060102T15:04:05-0700"
	hostPlaceholder    = "https://{edgegrid_ref.host}"

	statusActive  = "ACTIVE"
	statusPending = "PENDING_ACTIVATION"

	permListRead  = "client-list:READ"
	permListWrite = "client-list:WRITE"
	permAppsec    = "appsec:READ"
)

var (
	contractShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{1,31}$`)
	groupShape    = regexp.MustCompile(`^[1-9][0-9]{0,11}$`)
	listShape     = regexp.MustCompile(`^[0-9]{1,12}_[A-Z0-9]{1,64}$`)
	policyShape   = regexp.MustCompile(`^[A-Za-z0-9]{4}_[0-9]{1,12}$`)
	tokenShape    = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{8,256}$`)
	hostShape     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.akamaiapis\.net$`)
	settingSet    = []string{"contract", "group", "list_id", "network", "policy", "edgegrid_ref"}
)

type connector struct {
	scope    waf.Scope
	deps     waf.Deps
	contract string
	group    int64
	list     string
	network  string
	policy   string
	ref      string
	root     string
}

type credential struct {
	Host         string `json:"host"`
	ClientToken  string `json:"client_token"`
	ClientSecret string `json:"client_secret"`
	AccessToken  string `json:"access_token"`
}

type item struct {
	Value          string `json:"value"`
	Description    string `json:"description"`
	ExpirationDate string `json:"expirationDate"`
	CreatedVersion int64  `json:"createdVersion"`
}

type clientList struct {
	kind          string
	contract      string
	group         int64
	locked        bool
	version       int64
	activeVersion int64
	status        string
	items         []item
}

type activation struct {
	ID      int64  `json:"activationId"`
	Status  string `json:"activationStatus"`
	Version int64  `json:"version"`
}

func init() {
	waf.Register(Provider, New)
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if cfg.Provider != Provider {
		return nil, errors.New("provider ID must be akamai_client_lists")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil || deps.Owner == "" {
		return nil, errors.New("the connector requires a network client, vault, clock and owner marker")
	}
	if len(cfg.Settings) != len(settingSet) {
		return nil, errors.New("Akamai settings must be exactly contract, group, list_id, network, policy, edgegrid_ref")
	}
	for _, key := range settingSet {
		if _, ok := cfg.Settings[key]; !ok {
			return nil, fmt.Errorf("missing Akamai setting: %s", key)
		}
	}
	c := &connector{scope: cfg.Scope, deps: deps, contract: cfg.Settings["contract"], list: cfg.Settings["list_id"], network: cfg.Settings["network"], policy: cfg.Settings["policy"], ref: cfg.Settings["edgegrid_ref"]}
	switch {
	case !contractShape.MatchString(c.contract):
		return nil, errors.New("contract format is invalid")
	case !groupShape.MatchString(cfg.Settings["group"]):
		return nil, errors.New("group must be a positive integer")
	case !listShape.MatchString(c.list):
		return nil, errors.New("list_id format is invalid")
	case c.network != "STAGING" && c.network != "PRODUCTION":
		return nil, errors.New("network can only be STAGING or PRODUCTION")
	case !policyShape.MatchString(c.policy):
		return nil, errors.New("policy format is invalid")
	case !waf.SecretRef(c.ref):
		return nil, errors.New("edgegrid_ref can only be an agent vault reference")
	}
	c.group, _ = strconv.ParseInt(cfg.Settings["group"], 10, 64)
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
	return Provider + ":" + c.contract + ":" + c.network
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
			{Code: "ACTIVATION_NOT_TIMELY", Detail: "A change does not take effect until it is activated on the configured network; if the remaining time does not exceed 10 minutes or the activation is awaiting approval, only the local restriction is applied."},
			{Code: "SINGLE_NETWORK_PER_CONNECTION", Detail: "A connection activates only the STAGING network or only the PRODUCTION network."},
			{Code: "ACTIVATION_COVERS_WHOLE_LIST", Detail: "Activation publishes the whole latest version of the list; the list must be dedicated to this connection."},
			{Code: "PROVIDER_EXPIRY_NOT_RELIED_ON", Detail: "The expirationDate field is written, but its effect on the network could not be verified, so expiry is tracked locally."},
			{Code: "OTHER_CONFIGS_NOT_INSPECTED", Detail: "Whether other security configurations use the list is not inspected."},
		},
		Permissions: []string{permListRead, permListWrite, permAppsec},
	}
}

func (c *connector) marker(member waf.Member) string {
	return c.deps.Owner + " " + member.ActionID
}

func (c *connector) ours(entry *item) bool {
	if entry == nil || !strings.HasPrefix(entry.Description, c.deps.Owner+" ") {
		return false
	}
	_, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimSuffix(entry.Value, "/32"), "/128"))
	return err == nil
}

func (c *connector) credential(ctx context.Context) (credential, error) {
	raw, err := c.deps.Secrets.Resolve(ctx, c.ref)
	if err != nil {
		return credential{}, waf.Fail(waf.Auth, "SECRET_UNAVAILABLE")
	}
	var cred credential
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cred) != nil || !tokenShape.MatchString(cred.ClientToken) || !tokenShape.MatchString(cred.ClientSecret) || !tokenShape.MatchString(cred.AccessToken) {
		return credential{}, waf.Fail(waf.Auth, "SECRET_INVALID")
	}
	if c.root == "" && (len(cred.Host) > 253 || !hostShape.MatchString(cred.Host)) {
		return credential{}, waf.Fail(waf.Auth, "SECRET_INVALID")
	}
	return cred, nil
}

func mac(key, message string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(message))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func nonce() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

func authorization(cred credential, method string, target *url.URL, body []byte, at time.Time, unique string) string {
	stamp := at.UTC().Format(stampForm)
	unsigned := "EG1-HMAC-SHA256 client_token=" + cred.ClientToken + ";access_token=" + cred.AccessToken + ";timestamp=" + stamp + ";nonce=" + unique + ";"
	hash := ""
	if method == http.MethodPost && len(body) > 0 {
		signed := body
		if len(signed) > maxSigned {
			signed = signed[:maxSigned]
		}
		sum := sha256.Sum256(signed)
		hash = base64.StdEncoding.EncodeToString(sum[:])
	}
	data := strings.Join([]string{method, target.Scheme, target.Host, target.RequestURI(), "", hash, unsigned}, "\t")
	return unsigned + "signature=" + mac(mac(cred.ClientSecret, stamp), data)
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

func (c *connector) do(ctx context.Context, method, path string, payload any) ([]byte, error) {
	write := method != http.MethodGet
	cred, err := c.credential(ctx)
	if err != nil {
		return nil, err
	}
	var body []byte
	var reader io.Reader
	if write {
		if body, err = json.Marshal(payload); err != nil {
			return nil, waf.Fail(waf.Rejected, "REQUEST_INVALID")
		}
		reader = bytes.NewReader(body)
	}
	base := c.root
	if base == "" {
		base = "https://" + cred.Host
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, base+path, reader)
	if err != nil {
		return nil, waf.Fail(waf.Rejected, "REQUEST_INVALID")
	}
	unique, err := nonce()
	if err != nil {
		return nil, waf.Fail(waf.Temporary, "NONCE_UNAVAILABLE")
	}
	now := c.deps.Now()
	request.Header.Set("Accept", "application/json")
	if write {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Authorization", authorization(cred, method, request.URL, body, now, unique))
	response, err := c.deps.HTTP.Do(request)
	if err != nil {
		return nil, transport(err, write)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		return nil, transport(err, write)
	}
	status := response.StatusCode
	if status >= 300 {
		var problem struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(raw, &problem)
		kind := strings.ToLower(problem.Type[strings.LastIndex(problem.Type, "/")+1:])
		quota := strings.Contains(kind, "limit") || strings.Contains(kind, "quota") || strings.Contains(kind, "exceed")
		switch {
		case status == http.StatusTooManyRequests:
			retry := response.Header.Get("Retry-After")
			if next, err := time.Parse(time.RFC3339, response.Header.Get("X-RateLimit-Next")); retry == "" && err == nil && next.After(now) {
				return nil, waf.Slow(next.Sub(now))
			}
			return nil, waf.FromHTTP(status, retry, now)
		case quota && (status == http.StatusBadRequest || status == http.StatusForbidden || status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity):
			return nil, waf.Fail(waf.Rejected, "QUOTA_EXCEEDED")
		case status == http.StatusNotFound:
			return nil, waf.Fail(waf.Rejected, "RESOURCE_NOT_FOUND")
		}
		if failure := waf.FromHTTP(status, "", now); failure != nil {
			return nil, failure
		}
		return nil, waf.Fail(waf.Temporary, "UNEXPECTED_STATUS")
	}
	if len(raw) > maxBody {
		return nil, waf.Fail(waf.Temporary, "RESPONSE_TOO_LARGE")
	}
	return raw, nil
}

func (c *connector) listPath() string {
	return listBase + "/lists/" + c.list
}

func (c *connector) fetch(ctx context.Context) (clientList, error) {
	raw, err := c.do(ctx, http.MethodGet, c.listPath()+"?includeItems=true", nil)
	if err != nil {
		return clientList{}, err
	}
	var body struct {
		ListID            *string `json:"listId"`
		Kind              *string `json:"type"`
		Version           *int64  `json:"version"`
		ItemsCount        *int    `json:"itemsCount"`
		Contract          string  `json:"contractId"`
		Group             int64   `json:"groupId"`
		ReadOnly          bool    `json:"readOnly"`
		Deprecated        bool    `json:"deprecated"`
		StagingStatus     string  `json:"stagingActivationStatus"`
		ProductionStatus  string  `json:"productionActivationStatus"`
		StagingVersion    int64   `json:"stagingActiveVersion"`
		ProductionVersion int64   `json:"productionActiveVersion"`
		Items             *[]item `json:"items"`
	}
	if json.Unmarshal(raw, &body) != nil || body.ListID == nil || *body.ListID != c.list || body.Kind == nil || body.Version == nil || body.ItemsCount == nil || body.Items == nil {
		return clientList{}, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	if len(*body.Items) != *body.ItemsCount {
		return clientList{}, waf.Fail(waf.Temporary, "PARTIAL_READ")
	}
	list := clientList{kind: *body.Kind, contract: body.Contract, group: body.Group, locked: body.ReadOnly || body.Deprecated, version: *body.Version, items: *body.Items, status: body.StagingStatus, activeVersion: body.StagingVersion}
	if c.network == "PRODUCTION" {
		list.status, list.activeVersion = body.ProductionStatus, body.ProductionVersion
	}
	return list, nil
}

func (c *connector) getList(ctx context.Context) (clientList, error) {
	list, err := c.fetch(ctx)
	switch {
	case err != nil:
		return clientList{}, err
	case list.contract != c.contract || list.group != c.group:
		return clientList{}, waf.Fail(waf.Rejected, "LIST_SCOPE_MISMATCH")
	case list.kind != "IP":
		return clientList{}, waf.Fail(waf.Rejected, "LIST_TYPE_UNSUPPORTED")
	case list.locked:
		return clientList{}, waf.Fail(waf.Rejected, "LIST_READ_ONLY")
	}
	return list, nil
}

func (l clientList) active(entry *item) bool {
	return (l.status == statusActive || l.status == "MODIFIED" || l.status == statusPending) && entry.CreatedVersion > 0 && l.activeVersion >= entry.CreatedVersion
}

func (l clientList) caughtUp() bool {
	return l.status == statusActive && l.activeVersion == l.version
}

func (c *connector) locate(items []item, ip netip.Addr) (*item, bool) {
	ip = ip.Unmap()
	var exact *item
	wider := false
	for i := range items {
		var prefix netip.Prefix
		if addr, err := netip.ParseAddr(items[i].Value); err == nil {
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		} else if parsed, err := netip.ParsePrefix(items[i].Value); err == nil {
			prefix = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()).Masked()
			if parsed.Addr().Is4In6() && parsed.Bits() >= 96 {
				prefix = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()-96).Masked()
			}
		} else {
			continue
		}
		if !prefix.Contains(ip) {
			continue
		}
		if prefix.Bits() != ip.BitLen() {
			wider = true
		} else if exact == nil || (!c.ours(exact) && c.ours(&items[i])) {
			exact = &items[i]
		}
	}
	return exact, wider
}

func (c *connector) networkStatus(ctx context.Context) (activation, error) {
	raw, err := c.do(ctx, http.MethodGet, c.listPath()+"/environments/"+c.network+"/status", nil)
	if waf.CodeOf(err) == "RESOURCE_NOT_FOUND" {
		return activation{}, nil
	}
	if err != nil {
		return activation{}, err
	}
	var act activation
	if json.Unmarshal(raw, &act) != nil {
		return activation{}, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	return act, nil
}

func (c *connector) activate(ctx context.Context, comment string) (activation, error) {
	raw, err := c.do(ctx, http.MethodPost, c.listPath()+"/activations", c.activationBody(comment))
	if err != nil {
		return activation{}, err
	}
	var act activation
	if json.Unmarshal(raw, &act) != nil || act.ID < 1 || act.Status == "" {
		return activation{}, waf.Fail(waf.Unknown, "RESPONSE_INVALID")
	}
	return act, nil
}

func (c *connector) activationBody(comment string) map[string]any {
	return map[string]any{"action": "ACTIVATE", "network": c.network, "comments": comment, "notificationRecipients": []string{}, "siebelTicketId": ""}
}

func appendBody(value, description, expiration string) map[string]any {
	return map[string]any{"append": []map[string]any{{"value": value, "description": description, "expirationDate": expiration, "tags": []string{}}}, "update": []any{}, "delete": []any{}}
}

func deleteBody(value string) map[string]any {
	return map[string]any{"append": []any{}, "update": []any{}, "delete": []map[string]any{{"value": value}}}
}

func operation(id int64) string {
	return "activation:" + strconv.FormatInt(id, 10)
}

func expiry(entry *item) time.Time {
	at, err := time.Parse(time.RFC3339, entry.ExpirationDate)
	if err != nil {
		return time.Time{}
	}
	return at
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

func (c *connector) untimely(ctx context.Context, value string) (waf.Status, error) {
	if _, err := c.do(ctx, http.MethodPost, c.listPath()+"/items", deleteBody(value)); err != nil {
		return waf.Status{}, err
	}
	return waf.Status{}, waf.Fail(waf.Unsupported, "ACTIVATION_NOT_TIMELY")
}

func (c *connector) Add(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.check(member); err != nil {
		return waf.Status{}, err
	}
	now := c.deps.Now()
	expire := member.ExpiresAt.UTC().Truncate(time.Second)
	timely := expire.Sub(now) > activationEstimate
	list, err := c.getList(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	exact, wider := c.locate(list.items, member.IP)
	value := member.IP.Unmap().String()
	switch {
	case c.ours(exact) && list.active(exact):
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: exact.Value, Evidence: waf.EvidenceMembership, CheckedAt: now, ProviderExpiry: expiry(exact)}, nil
	case c.ours(exact):
		value = exact.Value
		act, err := c.networkStatus(ctx)
		if err != nil {
			return waf.Status{}, err
		}
		if act.Status == statusPending && act.Version >= exact.CreatedVersion {
			return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: value, Evidence: waf.EvidenceAccepted, Operation: operation(act.ID), ProviderExpiry: expiry(exact)}, nil
		}
		if !timely {
			return c.untimely(ctx, value)
		}
	case exact != nil:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, RemoteRef: exact.Value, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case !timely:
		return waf.Status{}, waf.Fail(waf.Unsupported, "ACTIVATION_NOT_TIMELY")
	default:
		if _, err := c.do(ctx, http.MethodPost, c.listPath()+"/items", appendBody(value, c.marker(member), expire.Format(time.RFC3339))); err != nil {
			return waf.Status{}, err
		}
	}
	act, err := c.activate(ctx, c.marker(member))
	if err != nil {
		return waf.Status{}, err
	}
	accepted := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: value, Evidence: waf.EvidenceAccepted, Operation: operation(act.ID), ProviderExpiry: expire}
	switch act.Status {
	case statusPending:
		return accepted, nil
	case statusActive:
	default:
		return c.untimely(ctx, value)
	}
	after, err := c.getList(ctx)
	if err != nil {
		return accepted, nil
	}
	if stored, _ := c.locate(after.items, member.IP); c.ours(stored) && after.active(stored) {
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: stored.Value, Evidence: waf.EvidenceMembership, CheckedAt: c.deps.Now(), ProviderExpiry: expiry(stored)}, nil
	}
	return accepted, nil
}

func (c *connector) removalState(ctx context.Context, list clientList) (waf.Status, bool, error) {
	now := c.deps.Now()
	if list.caughtUp() {
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, CheckedAt: now}, true, nil
	}
	act, err := c.networkStatus(ctx)
	if err != nil {
		return waf.Status{}, false, err
	}
	if act.Status == statusPending && act.Version == list.version {
		return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted, Operation: operation(act.ID)}, true, nil
	}
	return waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceNone}, false, nil
}

func (c *connector) Status(ctx context.Context, member waf.Member) (waf.Status, error) {
	if err := c.check(member); err != nil {
		return waf.Status{}, err
	}
	list, err := c.getList(ctx)
	if err != nil {
		return waf.Status{}, err
	}
	now := c.deps.Now()
	exact, wider := c.locate(list.items, member.IP)
	switch {
	case c.ours(exact) && list.active(exact):
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: exact.Value, Evidence: waf.EvidenceMembership, CheckedAt: now, ProviderExpiry: expiry(exact)}, nil
	case c.ours(exact):
		act, err := c.networkStatus(ctx)
		if err != nil {
			return waf.Status{}, err
		}
		status := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, RemoteRef: exact.Value, Evidence: waf.EvidenceNone, ProviderExpiry: expiry(exact)}
		if act.Status == statusPending && act.Version >= exact.CreatedVersion {
			status.Evidence, status.Operation = waf.EvidenceAccepted, operation(act.ID)
		}
		return status, nil
	case exact != nil:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, RemoteRef: exact.Value, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case !member.Claimed:
		return waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	}
	status, _, err := c.removalState(ctx, list)
	if status.Presence == waf.Absent {
		status.Evidence = waf.EvidenceMembership
	}
	return status, err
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
	exact, wider := c.locate(list.items, member.IP)
	gone := waf.Status{Presence: waf.Absent, Owner: waf.OwnerUnknown, Evidence: waf.EvidenceRemoval, CheckedAt: now}
	switch {
	case exact != nil && !c.ours(exact):
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, RemoteRef: exact.Value, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case exact != nil && !member.Claimed:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerOurs, RemoteRef: exact.Value, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case exact != nil:
		if _, err := c.do(ctx, http.MethodPost, c.listPath()+"/items", deleteBody(exact.Value)); err != nil {
			return waf.Status{}, err
		}
	case wider:
		return waf.Status{Presence: waf.Present, Owner: waf.OwnerForeign, Evidence: waf.EvidenceMembership, CheckedAt: now}, nil
	case !member.Claimed:
		return gone, nil
	default:
		status, settled, err := c.removalState(ctx, list)
		if err != nil {
			return waf.Status{}, err
		}
		if settled {
			if status.Presence == waf.Absent {
				status.Evidence = waf.EvidenceRemoval
			}
			return status, nil
		}
	}
	act, err := c.activate(ctx, c.marker(member))
	if err != nil {
		return waf.Status{}, err
	}
	accepted := waf.Status{Presence: waf.Pending, Owner: waf.OwnerOurs, Evidence: waf.EvidenceAccepted, Operation: operation(act.ID)}
	switch act.Status {
	case statusPending:
		return accepted, nil
	case statusActive:
	default:
		return waf.Status{}, waf.Fail(waf.Temporary, "ACTIVATION_FAILED")
	}
	after, err := c.getList(ctx)
	if err != nil {
		return accepted, nil
	}
	if stored, _ := c.locate(after.items, member.IP); !c.ours(stored) && after.caughtUp() {
		gone.CheckedAt = c.deps.Now()
		return gone, nil
	}
	return accepted, nil
}

func (c *connector) Members(ctx context.Context) ([]waf.Remote, error) {
	list, err := c.getList(ctx)
	if err != nil {
		return nil, err
	}
	members := []waf.Remote{}
	for i := range list.items {
		if !c.ours(&list.items[i]) {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimSuffix(list.items[i].Value, "/32"), "/128"))
		if err != nil {
			continue
		}
		members = append(members, waf.Remote{IP: ip.Unmap(), RemoteRef: list.items[i].Value, Owner: waf.OwnerOurs})
	}
	return members, nil
}

func (c *connector) Preview(name string, member waf.Member) ([]waf.Step, error) {
	if err := c.check(member); err != nil {
		return nil, err
	}
	base := c.root
	if base == "" {
		base = hostPlaceholder
	}
	step := func(method, path string, body any, note string) waf.Step {
		headers := map[string]string{"Authorization": "EG1-HMAC-SHA256 client_token={client_token};access_token={access_token};timestamp={timestamp};nonce={nonce};signature={signature}"}
		if method == http.MethodPost {
			headers["Content-Type"] = "application/json"
		}
		return waf.Step{Operation: name, Method: method, URL: base + path, Headers: waf.Mask(headers), Body: body, Note: note}
	}
	value := member.IP.Unmap().String()
	read := step(http.MethodGet, c.listPath()+"?includeItems=true", nil, "The list is read with all of its items; the item count is compared with itemsCount.")
	poll := step(http.MethodGet, c.listPath()+"/environments/"+c.network+"/status", nil, "Only the "+c.network+" network's activation status is polled.")
	enable := step(http.MethodPost, c.listPath()+"/activations", c.activationBody(c.marker(member)), "Only the "+c.network+" network is activated; the change counts as pending until it is ACTIVE.")
	verify := step(http.MethodGet, c.listPath()+"?includeItems=true", nil, "The active version and the item are read again.")
	switch name {
	case waf.OpStatus:
		return []waf.Step{read, poll}, nil
	case waf.OpAdd:
		body := appendBody(value, c.marker(member), member.ExpiresAt.UTC().Truncate(time.Second).Format(time.RFC3339))
		return []waf.Step{read, step(http.MethodPost, c.listPath()+"/items", body, "A single address is added with the owner marker; nothing is written if the remaining time is too short for activation."), enable, poll, verify}, nil
	case waf.OpRemove:
		return []waf.Step{read, step(http.MethodPost, c.listPath()+"/items", deleteBody(value), "Only our own entry carrying the owner marker is deleted."), enable, poll, verify}, nil
	}
	return nil, waf.Fail(waf.Rejected, "OPERATION_UNKNOWN")
}

type condition struct {
	Type          string          `json:"type"`
	PositiveMatch bool            `json:"positiveMatch"`
	Value         json.RawMessage `json:"value"`
	UseXFF        bool            `json:"useXForwardForHeaders"`
	ValueWildcard bool            `json:"valueWildcard"`
}

type customRule struct {
	Operation    string      `json:"operation"`
	Conditions   []condition `json:"conditions"`
	StagingOnly  bool        `json:"stagingOnly"`
	SamplingRate *int        `json:"samplingRate"`
	Period       *struct {
		Status string `json:"status"`
	} `json:"effectiveTimePeriod"`
}

func (v condition) values() []string {
	var many []string
	if json.Unmarshal(v.Value, &many) == nil {
		return many
	}
	var one string
	if json.Unmarshal(v.Value, &one) == nil {
		return []string{one}
	}
	return nil
}

func (v condition) only(want string) bool {
	values := v.values()
	return v.PositiveMatch && len(values) == 1 && values[0] == want
}

func (c *connector) references(rule customRule) bool {
	for _, v := range rule.Conditions {
		if v.Type != "clientListMatch" && v.Type != "networkListCondition" {
			continue
		}
		for _, value := range v.values() {
			if value == c.list {
				return true
			}
		}
	}
	return false
}

func (c *connector) bound(rule customRule, scope waf.Scope) bool {
	if rule.Operation != "AND" || len(rule.Conditions) != 4 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range rule.Conditions {
		if seen[v.Type] {
			return false
		}
		seen[v.Type] = true
		ok := false
		switch v.Type {
		case "clientListMatch":
			ok = v.only(c.list) && !v.UseXFF
		case "hostMatch":
			ok = v.only(scope.Host) && !strings.ContainsAny(scope.Host, "*?")
		case "requestMethodMatch":
			ok = v.only(scope.Method)
		case "pathMatch":
			ok = v.only(scope.Path) && !strings.ContainsAny(scope.Path, "*?")
		}
		if !ok {
			return false
		}
	}
	return true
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
			if len(report.Granted) == 0 || report.Granted[len(report.Granted)-1] != permission {
				report.Granted = append(report.Granted, permission)
			}
			return true, nil
		case waf.CodeOf(err) == "CONNECT_FAILED" || waf.CodeOf(err) == "PROVIDER_UNREACHABLE":
			return false, nil
		case waf.KindOf(err) == waf.Auth && strings.HasPrefix(waf.CodeOf(err), "SECRET_"):
			return false, err
		case waf.KindOf(err) == waf.Auth && initial:
			report.Reachable = true
			return false, nil
		case waf.KindOf(err) == waf.Auth || waf.CodeOf(err) == "RESOURCE_NOT_FOUND":
			report.Reachable = true
			report.Missing = append(report.Missing, permission)
			issue("SCOPE_NOT_VERIFIABLE", "The resource could not be read or a permission is missing; the rule binding could not be proven.")
			return false, nil
		}
		return false, err
	}
	list, err := c.fetch(ctx)
	if ok, fatal := settle(permListRead, err); !ok {
		return report, fatal
	}
	if list.contract != c.contract || list.group != c.group {
		issue("LIST_SCOPE_MISMATCH", "The list is not in the configured contract and group.")
	}
	if list.kind != "IP" {
		issue("LIST_TYPE_UNSUPPORTED", "The list is not of type IP.")
	}
	if list.locked {
		issue("LIST_READ_ONLY", "The list is read-only or deprecated.")
	}
	raw, err := c.do(ctx, http.MethodGet, appsecBase+"/configs", nil)
	if ok, fatal := settle(permAppsec, err); !ok {
		return report, fatal
	}
	var configs struct {
		Configurations *[]struct {
			ID                int64 `json:"id"`
			StagingVersion    int64 `json:"stagingVersion"`
			ProductionVersion int64 `json:"productionVersion"`
		} `json:"configurations"`
	}
	if json.Unmarshal(raw, &configs) != nil || configs.Configurations == nil {
		return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	base := ""
	versioned := ""
	for i, config := range *configs.Configurations {
		version := config.StagingVersion
		if c.network == "PRODUCTION" {
			version = config.ProductionVersion
		}
		if version < 1 || config.ID < 1 {
			continue
		}
		if i >= maxConfigs {
			issue("CONFIGS_NOT_INSPECTED", "There are too many security configurations; the policy could not be searched for.")
			break
		}
		candidate := appsecBase + "/configs/" + strconv.FormatInt(config.ID, 10)
		raw, err := c.do(ctx, http.MethodGet, candidate+"/versions/"+strconv.FormatInt(version, 10)+"/security-policies", nil)
		if ok, fatal := settle(permAppsec, err); !ok {
			return report, fatal
		}
		var policies struct {
			Policies []struct {
				ID string `json:"policyId"`
			} `json:"policies"`
		}
		if json.Unmarshal(raw, &policies) != nil {
			return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		for _, policy := range policies.Policies {
			if policy.ID == c.policy {
				base, versioned = candidate, candidate+"/versions/"+strconv.FormatInt(version, 10)+"/security-policies/"+c.policy
			}
		}
		if base != "" {
			break
		}
	}
	if base == "" {
		issue("POLICY_NOT_FOUND", "The security policy was not found in a configuration version active on the "+c.network+" network.")
		return report, nil
	}
	raw, err = c.do(ctx, http.MethodGet, versioned+"/custom-rules", nil)
	if ok, fatal := settle(permAppsec, err); !ok {
		return report, fatal
	}
	type ruleAction struct {
		Action string `json:"action"`
		ID     int64  `json:"id"`
		RuleID int64  `json:"ruleId"`
	}
	var wrapped struct {
		CustomRules *[]ruleAction `json:"customRules"`
	}
	var actions []ruleAction
	if json.Unmarshal(raw, &actions) != nil {
		if json.Unmarshal(raw, &wrapped) != nil || wrapped.CustomRules == nil {
			return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		actions = *wrapped.CustomRules
	}
	raw, err = c.do(ctx, http.MethodGet, base+"/custom-rules", nil)
	if ok, fatal := settle(permAppsec, err); !ok {
		return report, fatal
	}
	var index struct {
		CustomRules *[]struct {
			ID int64 `json:"id"`
		} `json:"customRules"`
	}
	if json.Unmarshal(raw, &index) != nil || index.CustomRules == nil {
		return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
	}
	if len(*index.CustomRules) > maxRules {
		issue("RULES_NOT_INSPECTED", "There are too many custom rules; it could not be proven that no other rule uses the list.")
		return report, nil
	}
	var own *customRule
	var ownID int64
	references := 0
	for _, entry := range *index.CustomRules {
		raw, err := c.do(ctx, http.MethodGet, base+"/custom-rules/"+strconv.FormatInt(entry.ID, 10), nil)
		if ok, fatal := settle(permAppsec, err); !ok {
			return report, fatal
		}
		var rule customRule
		if json.Unmarshal(raw, &rule) != nil {
			return report, waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		if !c.references(rule) {
			continue
		}
		references++
		if own == nil {
			own, ownID = &rule, entry.ID
		}
	}
	switch {
	case references == 0:
		issue("RULE_NOT_BOUND", "No custom rule uses this list.")
	case references > 1:
		issue("LIST_SHARED_WITH_OTHER_RULES", "The list is used by more than one custom rule.")
	}
	if own != nil {
		action := ""
		for _, entry := range actions {
			if entry.ID == ownID || entry.RuleID == ownID {
				action = entry.Action
			}
		}
		if action != "deny" && !strings.HasPrefix(action, "deny_custom_") {
			issue("RULE_ACTION_NOT_DENY", "The rule's action in this policy is not deny.")
		}
		if !c.bound(*own, scope) {
			issue("RULE_SCOPE_MISMATCH", "The rule conditions are not limited to exactly this list, hostname, method and path.")
		}
		expired := own.Period != nil && (strings.EqualFold(own.Period.Status, "expired") || strings.EqualFold(own.Period.Status, "inactive"))
		if expired || (own.SamplingRate != nil && *own.SamplingRate < 100) || (own.StagingOnly && c.network == "PRODUCTION") {
			issue("RULE_DISABLED", "The rule is expired, sampled, or defined for STAGING only.")
		}
	}
	raw, err = c.do(ctx, http.MethodGet, versioned+"/ip-geo-firewall", nil)
	if ok, fatal := settle(permAppsec, err); !ok {
		return report, fatal
	}
	if bytes.Contains(raw, []byte(`"`+c.list+`"`)) {
		issue("LIST_SHARED_WITH_OTHER_RULES", "The list is also used by the policy's IP/Geo firewall.")
	}
	report.ScopeOK = len(report.ScopeIssues) == 0 && len(report.Missing) == 0
	return report, nil
}
