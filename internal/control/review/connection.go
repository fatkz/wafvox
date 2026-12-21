package review

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/ai/celeris"
	"wafcore/internal/ai/compat"
	"wafcore/internal/authn"
	"wafcore/internal/control/alerts"
	"wafcore/internal/control/core"
)

const (
	celerisAddress       = "https://inference.celeris.ai"
	SourcePanel          = "panel"
	SourceInstallation   = "installation"
	SourceNone           = "none"
	keyKept              = "kept"
	keyReplaced          = "replaced"
	keyRemoved           = "removed"
	keyNone              = "none"
	codeKeyMissing       = "PROVIDER_KEY_MISSING"
	codeConnectionAbsent = "PROVIDER_CONNECTION_MISSING"
	codeKeyUnreadable    = "PROVIDER_KEY_UNREADABLE"
	refusalForbidden     = "forbidden"
	saveAttempts         = 3
)

var errSettled = errors.New("settings need no change")

var (
	connectionKinds = []string{ProviderCeleris, ProviderCompatible}
	celerisKeyShape = regexp.MustCompile(`^[A-Za-z0-9_\-.]{8,256}$`)
	priceShape      = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,9})?$`)
)

type ConnectionSpec struct {
	Org           string
	Kind          string
	Address       string
	DecisionModel string
	DraftModel    string
	Price         ai.Price
	Key           ai.Secret
}

type Connected struct {
	External External
	Resume   func()
	Close    func()
}

type Connector func(spec ConnectionSpec) (Connected, error)

type ConnectionInput struct {
	Address       *string `json:"address"`
	DecisionModel *string `json:"decision_model"`
	DraftModel    *string `json:"draft_model"`
	InputPrice    *string `json:"input_price"`
	OutputPrice   *string `json:"output_price"`
	APIKey        *string `json:"api_key"`
}

type ConnectionView struct {
	Kind          string  `json:"kind"`
	Configured    bool    `json:"configured"`
	Active        bool    `json:"active"`
	Source        string  `json:"source"`
	Address       string  `json:"address"`
	DecisionModel string  `json:"decision_model"`
	DraftModel    string  `json:"draft_model"`
	InputPrice    string  `json:"input_price"`
	OutputPrice   string  `json:"output_price"`
	KeyStored     bool    `json:"key_stored"`
	KeyUpdatedAt  *string `json:"key_updated_at"`
	KeyUpdatedBy  *string `json:"key_updated_by"`
	Revision      int64   `json:"revision"`
	UpdatedAt     *string `json:"updated_at"`
	UpdatedBy     *string `json:"updated_by"`
}

type ConnectionsView struct {
	Items           []ConnectionView `json:"items"`
	InstallationKey bool             `json:"installation_key"`
	Editable        bool             `json:"editable"`
	Allowed         bool             `json:"allowed"`
}

type sealer struct {
	key []byte
}

func newSealer(key []byte) (*sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("key for sealing provider keys must be 32 bytes")
	}
	return &sealer{key: append([]byte(nil), key...)}, nil
}

func (s *sealer) bound(org, kind string) []byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("wafcore-ai-connection\x00api-key\x00" + org + "\x00" + kind))
	return mac.Sum(nil)
}

func (s *sealer) seal(org, kind, plain string) ([]byte, error) {
	return authn.Seal(s.bound(org, kind), []byte(plain))
}

func (s *sealer) open(org, kind string, sealed []byte) (ai.Secret, error) {
	plain, err := authn.Open(s.bound(org, kind), sealed)
	if err != nil {
		return ai.NewSecret(""), errors.New("sealed provider key could not be opened")
	}
	return ai.NewSecret(string(plain)), nil
}

type backend struct {
	provider string
	missing  string
	external External
	keyID    string
	breaker  *ai.Breaker
	resume   func()
	close    func()
}

func (b *backend) usable() bool {
	return b != nil && b.external != nil
}

func (b *backend) open() bool {
	return b.usable() && b.breaker.State() == ai.BreakerOpen
}

func (b *backend) gap() string {
	if b == nil || b.missing == "" {
		return codeKeyMissing
	}
	return b.missing
}

func absent(provider string) *backend {
	code := codeKeyMissing
	if provider == ProviderCompatible {
		code = codeConnectionAbsent
	}
	return &backend{provider: provider, missing: code}
}

type version struct {
	incarnation int64
	revision    int64
}

func (s version) before(other version) bool {
	return s.incarnation < other.incarnation || s.incarnation == other.incarnation && s.revision < other.revision
}

type link struct {
	at      version
	backend *backend
}

type links struct {
	mu   sync.Mutex
	held map[string]link
}

func linkKey(org, kind string) string {
	return org + "\x00" + kind
}

func (l *links) get(org, kind string, at version) *backend {
	l.mu.Lock()
	defer l.mu.Unlock()
	if found, ok := l.held[linkKey(org, kind)]; ok && !found.at.before(at) {
		return found.backend
	}
	return nil
}

func (l *links) put(org, kind string, at version, made *backend) *backend {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := linkKey(org, kind)
	found, ok := l.held[key]
	if ok && !found.at.before(at) {
		if made.close != nil {
			made.close()
		}
		return found.backend
	}
	if ok && found.backend.close != nil {
		found.backend.close()
	}
	l.held[key] = link{at: at, backend: made}
	return made
}

func (l *links) drop(org, kind string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := linkKey(org, kind)
	if found, ok := l.held[key]; ok {
		if found.backend.close != nil {
			found.backend.close()
		}
		delete(l.held, key)
	}
}

func external(provider string) bool {
	return provider == ProviderCeleris || provider == ProviderCompatible
}

func (s *sealer) fingerprint(org, kind string, parts ...string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("wafcore-ai-connection\x00fingerprint\x00" + org + "\x00" + kind + "\x00" + strings.Join(parts, "\x00")))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (s *Service) fallbackFor(org string) *backend {
	if s.sealer == nil || !s.fallback.usable() {
		return s.fallback
	}
	if found, ok := s.shared.Load(org); ok {
		return found.(*backend)
	}
	bound := *s.fallback
	bound.keyID = s.sealer.fingerprint(org, ProviderCeleris, s.fallback.keyID)
	kept, _ := s.shared.LoadOrStore(org, &bound)
	return kept.(*backend)
}

func (s *Service) build(org string, conn Connection) *backend {
	if s.sealer == nil || s.connect == nil {
		return absent(conn.Kind)
	}
	key := ai.NewSecret("")
	if len(conn.SealedKey) > 0 {
		opened, err := s.sealer.open(org, conn.Kind, conn.SealedKey)
		if err != nil {
			s.logger.Error("stored provider key of an organisation could not be opened; the connection is not used until the key is entered again", "org", org, "kind", conn.Kind)
			return &backend{provider: conn.Kind, missing: codeKeyUnreadable}
		}
		key = opened
	}
	made, err := s.connect(ConnectionSpec{
		Org: org, Kind: conn.Kind, Address: conn.Address, DecisionModel: conn.DecisionModel, DraftModel: conn.DraftModel, Key: key,
		Price: ai.Price{InputNanoUSDPerMTok: conn.InputPriceNano, CachedInputNanoUSDPerMTok: conn.InputPriceNano, OutputNanoUSDPerMTok: conn.OutputPriceNano},
	})
	if err != nil || made.External == nil {
		s.logger.Error("provider connection of an organisation could not be built", "org", org, "kind", conn.Kind)
		return absent(conn.Kind)
	}
	return &backend{
		provider: conn.Kind, external: made.External, keyID: s.sealer.fingerprint(org, conn.Kind, conn.Address, conn.DecisionModel, conn.DraftModel, key.Reveal()),
		breaker: ai.NewBreaker(s.breakerConfig, s.clock), resume: made.Resume, close: made.Close,
	}
}

func (s *Service) resolve(ctx context.Context, org, provider string) (*backend, error) {
	if !external(provider) {
		return nil, nil
	}
	var conn Connection
	found := false
	if !s.forbidden {
		var err error
		if conn, found, err = s.store.Connection(ctx, org, provider); err != nil {
			return nil, err
		}
	}
	if !found {
		s.links.drop(org, provider)
		if provider == ProviderCeleris {
			return s.fallbackFor(org), nil
		}
		return absent(provider), nil
	}
	at := version{incarnation: conn.Incarnation, revision: conn.Revision}
	if cached := s.links.get(org, provider, at); cached != nil {
		return cached, nil
	}
	return s.links.put(org, provider, at, s.build(org, conn)), nil
}

func (s *Service) available(ctx context.Context, org string) (map[string]bool, error) {
	out := map[string]bool{ProviderCeleris: s.fallback.usable()}
	if s.forbidden {
		return out, nil
	}
	found, err := s.store.Connections(ctx, org)
	if err != nil {
		return nil, err
	}
	for _, conn := range found {
		out[conn.Kind] = s.sealer != nil && s.connect != nil
	}
	return out, nil
}

func parsePrice(text string) (int64, bool) {
	if !priceShape.MatchString(text) {
		return 0, false
	}
	whole, fraction, _ := strings.Cut(text, ".")
	var nano int64
	for _, digit := range whole + fraction + strings.Repeat("0", 9-len(fraction)) {
		nano = nano*10 + int64(digit-'0')
	}
	return nano, true
}

func (s *Service) connectionView(conn Connection, found bool, kind string, settings Settings) ConnectionView {
	view := ConnectionView{Kind: kind, Active: settings.Provider == kind, Source: SourceNone, InputPrice: formatUSD(0), OutputPrice: formatUSD(0)}
	if kind == ProviderCeleris {
		view.Address, view.DecisionModel, view.DraftModel = celerisAddress, celeris.ModelDecision, celeris.ModelDraft
		if s.fallback.usable() {
			view.Configured, view.Source = true, SourceInstallation
		}
	}
	if !found {
		return view
	}
	view.Configured, view.Source = true, SourcePanel
	view.KeyStored, view.KeyUpdatedAt, view.KeyUpdatedBy = len(conn.SealedKey) > 0, stampOptional(conn.KeyUpdatedAt), textOptional(conn.KeyUpdatedBy)
	view.Revision, view.UpdatedAt, view.UpdatedBy = conn.Revision, stampOptional(conn.UpdatedAt), textOptional(conn.UpdatedBy)
	if kind == ProviderCompatible {
		view.Address, view.DecisionModel, view.DraftModel = conn.Address, conn.DecisionModel, conn.DraftModel
		view.InputPrice, view.OutputPrice = formatUSD(conn.InputPriceNano), formatUSD(conn.OutputPriceNano)
	}
	return view
}

func (s *Service) Connections(ctx context.Context, actor *core.Actor) (ConnectionsView, error) {
	org, err := scope(actor, canRead)
	if err != nil {
		return ConnectionsView{}, err
	}
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return ConnectionsView{}, err
	}
	stored := map[string]Connection{}
	if !s.forbidden {
		found, err := s.store.Connections(ctx, org)
		if err != nil {
			return ConnectionsView{}, err
		}
		for _, conn := range found {
			stored[conn.Kind] = conn
		}
	}
	out := ConnectionsView{
		Items: make([]ConnectionView, 0, len(connectionKinds)), InstallationKey: s.fallback.usable(), Allowed: !s.forbidden,
		Editable: canManage(actor) && s.sealer != nil && s.connect != nil && !s.forbidden,
	}
	for _, kind := range connectionKinds {
		conn, ok := stored[kind]
		out.Items = append(out.Items, s.connectionView(conn, ok, kind, settings))
	}
	return out, nil
}

func receiver(address string) string {
	parsed, err := url.Parse(strings.TrimSpace(address))
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Host)
}

func (s *Service) addressProblem(org, raw string, err error) error {
	class := alerts.RefusalClass(err)
	switch class {
	case "syntax", "scheme", "userinfo", "port":
		return &Problem{Status: http.StatusBadRequest, Code: "ENDPOINT_URL_INVALID", Extra: map[string]any{"refusal": class}}
	case "":
		class = "unresolved"
	}
	s.logger.Warn("address of a custom endpoint was refused", "org", org, "host", receiver(raw), "class", class)
	return &Problem{Status: http.StatusBadRequest, Code: "ENDPOINT_TARGET_FORBIDDEN", Extra: map[string]any{"refusal": refusalForbidden}}
}

func receiverMoves(kind string, before Connection, found bool, next Connection) bool {
	if !found {
		return true
	}
	return kind == ProviderCompatible && receiver(before.Address) != receiver(next.Address)
}

func (s *Service) withdraw(ctx context.Context, actor *core.Actor, org, kind string, now time.Time) error {
	_, err := s.store.UpdateSettings(ctx, org, func(current Settings) (Settings, AuditEntry, error) {
		if current.Provider != kind || !current.PrivacyConfirmed {
			return current, AuditEntry{}, errSettled
		}
		next := current
		next.PrivacyConfirmed, next.PrivacyConfirmedBy, next.PrivacyConfirmedAt = false, "", time.Time{}
		next.UpdatedBy, next.UpdatedAt = actor.UserID, now
		summary := settingsSummary(next, []string{"privacy_confirmed"})
		summary["cause"] = "receiver_changed"
		return next, AuditEntry{Actor: actor, Action: "ai.settings_update", TargetType: "organization", TargetID: org, Summary: summary}, nil
	})
	if errors.Is(err, errSettled) {
		return nil
	}
	if err == nil {
		s.logger.Info("privacy declaration withdrawn because the receiver of the selected provider changed", "org", org, "kind", kind)
	}
	return err
}

type connectionChange struct {
	next    Connection
	key     string
	changed []string
}

func (s *Service) mergeConnection(org, kind string, current Connection, found bool, in ConnectionInput, address string, actor *core.Actor, now time.Time) (connectionChange, error) {
	out := connectionChange{next: current, key: keyNone, changed: []string{}}
	next := &out.next
	next.Kind = kind
	if len(current.SealedKey) > 0 {
		out.key = keyKept
	}
	if kind == ProviderCompatible {
		if in.Address == nil && !found {
			return out, invalid("ENDPOINT_URL_INVALID")
		}
		if in.Address != nil && address != current.Address {
			next.Address = address
			out.changed = append(out.changed, "address")
		}
		if in.DecisionModel != nil && strings.TrimSpace(*in.DecisionModel) != current.DecisionModel {
			next.DecisionModel = strings.TrimSpace(*in.DecisionModel)
			out.changed = append(out.changed, "decision_model")
		}
		if in.DraftModel != nil && strings.TrimSpace(*in.DraftModel) != current.DraftModel {
			next.DraftModel = strings.TrimSpace(*in.DraftModel)
			out.changed = append(out.changed, "draft_model")
		}
		if next.DraftModel == "" {
			next.DraftModel = next.DecisionModel
		}
		if !compat.ValidModel(next.DecisionModel) || !compat.ValidModel(next.DraftModel) {
			return out, invalid("MODEL_INVALID")
		}
		for _, price := range []struct {
			text  *string
			into  *int64
			label string
		}{{in.InputPrice, &next.InputPriceNano, "input_price"}, {in.OutputPrice, &next.OutputPriceNano, "output_price"}} {
			if price.text == nil {
				continue
			}
			nano, ok := parsePrice(strings.TrimSpace(*price.text))
			if !ok {
				return out, invalid("PRICE_INVALID")
			}
			if nano != *price.into {
				*price.into = nano
				out.changed = append(out.changed, price.label)
			}
		}
	} else if in.Address != nil || in.DecisionModel != nil || in.DraftModel != nil || in.InputPrice != nil || in.OutputPrice != nil {
		return out, invalid("CONNECTION_FIELD_FIXED")
	}
	if in.APIKey != nil {
		key := *in.APIKey
		if kind == ProviderCeleris && !celerisKeyShape.MatchString(key) || kind == ProviderCompatible && !compat.ValidKey(key) {
			return out, invalid("PROVIDER_KEY_INVALID")
		}
		sealed, err := s.sealer.seal(org, kind, key)
		if err != nil {
			return out, err
		}
		next.SealedKey, next.KeyUpdatedAt, next.KeyUpdatedBy = sealed, now, actor.UserID
		out.key = keyReplaced
		out.changed = append(out.changed, "api_key")
	}
	if kind == ProviderCeleris && len(next.SealedKey) == 0 {
		return out, invalid("PROVIDER_KEY_REQUIRED")
	}
	next.UpdatedAt, next.UpdatedBy = now, actor.UserID
	sort.Strings(out.changed)
	return out, nil
}

func connectionSummary(conn Connection, key string, changed []string) map[string]any {
	summary := map[string]any{"kind": conn.Kind, "changed": changed, "key": key}
	if conn.Kind == ProviderCompatible {
		summary["address"], summary["decision_model"], summary["draft_model"] = conn.Address, conn.DecisionModel, conn.DraftModel
		summary["input_price"], summary["output_price"] = formatUSD(conn.InputPriceNano), formatUSD(conn.OutputPriceNano)
	}
	return summary
}

func (s *Service) connectionScope(actor *core.Actor, kind string) (string, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return "", err
	}
	if !external(kind) {
		return "", reject(http.StatusNotFound, "CONNECTION_KIND_UNKNOWN")
	}
	if s.forbidden {
		return "", reject(http.StatusForbidden, "PANEL_CONNECTIONS_FORBIDDEN")
	}
	if s.sealer == nil || s.connect == nil || s.outbound == nil {
		return "", reject(http.StatusConflict, "CONNECTIONS_UNAVAILABLE")
	}
	return org, nil
}

func (s *Service) connectionChanged(ctx context.Context, org, kind string) {
	s.links.drop(org, kind)
	if settings, err := s.store.Settings(ctx, org); err != nil || settings.Provider != kind {
		return
	}
	lock := s.healthMu.of(org)
	lock.Lock()
	defer lock.Unlock()
	health, err := s.store.Health(ctx, org)
	if err != nil || !health.Halted && health.PausedUntil.IsZero() && health.State == "" {
		return
	}
	health.State, health.Halted, health.KeyID, health.PausedUntil = "", false, "", time.Time{}
	if err := s.store.SetHealth(ctx, org, health); err != nil {
		s.logger.Warn("ai health could not be saved", "org", org)
	}
}

func (s *Service) ProviderState(ctx context.Context, org string) (string, error) {
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return "", err
	}
	if !external(settings.Provider) {
		return ConnectionLocal, nil
	}
	b, err := s.resolve(ctx, org, settings.Provider)
	if err != nil {
		return "", err
	}
	if s.externalGate(settings, b) != "" {
		return ConnectionDisabled, nil
	}
	return ConnectionReady, nil
}

func (s *Service) viewOf(ctx context.Context, org, kind string) (ConnectionView, error) {
	settings, err := s.store.Settings(ctx, org)
	if err != nil {
		return ConnectionView{}, err
	}
	conn, found, err := s.store.Connection(ctx, org, kind)
	if err != nil {
		return ConnectionView{}, err
	}
	return s.connectionView(conn, found, kind, settings), nil
}

func (s *Service) SaveConnection(ctx context.Context, actor *core.Actor, kind string, in ConnectionInput) (ConnectionView, error) {
	org, err := s.connectionScope(actor, kind)
	if err != nil {
		return ConnectionView{}, err
	}
	address := ""
	if kind == ProviderCompatible && in.Address != nil {
		if address, err = s.outbound.Normalize(ctx, *in.Address); err != nil {
			return ConnectionView{}, s.addressProblem(org, *in.Address, err)
		}
	}
	now := s.clock.Now()
	var saved Connection
	for attempt := 1; ; attempt++ {
		before, found, err := s.store.Connection(ctx, org, kind)
		if err != nil {
			return ConnectionView{}, err
		}
		planned, err := s.mergeConnection(org, kind, before, found, in, address, actor, now)
		if err != nil {
			return ConnectionView{}, err
		}
		withdrawn := receiverMoves(kind, before, found, planned.next)
		if withdrawn {
			if err := s.withdraw(ctx, actor, org, kind, now); err != nil {
				return ConnectionView{}, err
			}
		}
		saved, err = s.store.SaveConnection(ctx, org, kind, func(current Connection, exists bool) (Connection, AuditEntry, error) {
			change, err := s.mergeConnection(org, kind, current, exists, in, address, actor, now)
			if err != nil {
				return current, AuditEntry{}, err
			}
			if !withdrawn && receiverMoves(kind, current, exists, change.next) {
				return current, AuditEntry{}, ErrBusy
			}
			entry := AuditEntry{Actor: actor, Action: "ai.connection_update", TargetType: "organization", TargetID: org, Summary: connectionSummary(change.next, change.key, change.changed)}
			return change.next, entry, nil
		})
		if errors.Is(err, ErrBusy) && attempt < saveAttempts {
			continue
		}
		if err != nil {
			return ConnectionView{}, err
		}
		break
	}
	s.connectionChanged(ctx, org, kind)
	s.logger.Info("ai provider connection changed", "org", org, "kind", kind, "revision", saved.Revision, "key_stored", len(saved.SealedKey) > 0)
	return s.viewOf(ctx, org, kind)
}

func (s *Service) RemoveConnectionKey(ctx context.Context, actor *core.Actor, kind string) (ConnectionView, error) {
	org, err := s.connectionScope(actor, kind)
	if err != nil {
		return ConnectionView{}, err
	}
	if kind == ProviderCeleris {
		return s.RemoveConnection(ctx, actor, kind)
	}
	now := s.clock.Now()
	_, err = s.store.SaveConnection(ctx, org, kind, func(current Connection, found bool) (Connection, AuditEntry, error) {
		if !found || len(current.SealedKey) == 0 {
			return current, AuditEntry{}, reject(http.StatusNotFound, "PROVIDER_KEY_NOT_STORED")
		}
		current.SealedKey, current.KeyUpdatedAt, current.KeyUpdatedBy = nil, time.Time{}, ""
		current.UpdatedAt, current.UpdatedBy = now, actor.UserID
		entry := AuditEntry{Actor: actor, Action: "ai.connection_update", TargetType: "organization", TargetID: org, Summary: connectionSummary(current, keyRemoved, []string{"api_key"})}
		return current, entry, nil
	})
	if err != nil {
		return ConnectionView{}, err
	}
	s.connectionChanged(ctx, org, kind)
	s.logger.Info("ai provider key removed", "org", org, "kind", kind)
	return s.viewOf(ctx, org, kind)
}

func (s *Service) RemoveConnection(ctx context.Context, actor *core.Actor, kind string) (ConnectionView, error) {
	org, err := s.connectionScope(actor, kind)
	if err != nil {
		return ConnectionView{}, err
	}
	if _, found, err := s.store.Connection(ctx, org, kind); err != nil {
		return ConnectionView{}, err
	} else if !found {
		return ConnectionView{}, reject(http.StatusNotFound, "CONNECTION_NOT_STORED")
	}
	if err := s.withdraw(ctx, actor, org, kind, s.clock.Now()); err != nil {
		return ConnectionView{}, err
	}
	entry := AuditEntry{Actor: actor, Action: "ai.connection_delete", TargetType: "organization", TargetID: org, Summary: map[string]any{"kind": kind}}
	removed, err := s.store.DeleteConnection(ctx, org, kind, entry)
	if err != nil {
		return ConnectionView{}, err
	}
	if !removed {
		return ConnectionView{}, reject(http.StatusNotFound, "CONNECTION_NOT_STORED")
	}
	s.connectionChanged(ctx, org, kind)
	s.logger.Info("ai provider connection removed", "org", org, "kind", kind)
	return s.viewOf(ctx, org, kind)
}
