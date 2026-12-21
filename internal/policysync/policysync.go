package policysync

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
)

const (
	activeFile = "policy.active.json"
	shadowFile = "policy.shadow.json"
	floorFile  = "policy.floor"
	grace      = 90 * time.Second
)

var Files = []string{activeFile, shadowFile, floorFile}

type Target interface {
	Swap(*engine.Snapshot) *engine.Snapshot
	SetShadow(*engine.Snapshot) *engine.Snapshot
}

type Applied struct {
	Serial int64  `json:"serial"`
	Label  string `json:"label"`
}

type Offer struct {
	Serial   int64  `json:"serial"`
	Label    string `json:"label"`
	Envelope string `json:"envelope,omitempty"`
}

type Assignment struct {
	Active *Offer `json:"active"`
	Shadow *Offer `json:"shadow"`
}

type Report struct {
	AppliedSerial int64  `json:"applied_serial"`
	AppliedLabel  string `json:"applied_label"`
	ShadowSerial  int64  `json:"shadow_serial"`
	Error         string `json:"error"`
}

type Refusal struct {
	Code    string
	Message string
}

func (r *Refusal) Error() string {
	return r.Message
}

type Manager struct {
	key    ed25519.PublicKey
	scope  policy.Scope
	dir    string
	target Target
	retire func(*engine.Snapshot)

	mu       sync.Mutex
	active   Applied
	shadow   Applied
	failure  string
	floor    int64
	fallback *engine.Snapshot
	prepare  func(*policy.Bundle) *policy.Bundle
}

func New(key ed25519.PublicKey, scope policy.Scope, dir string, target Target) *Manager {
	return &Manager{key: key, scope: scope, dir: dir, target: target, retire: func(old *engine.Snapshot) {
		time.AfterFunc(grace, old.Close)
	}}
}

func (m *Manager) Prepare(fn func(*policy.Bundle) *policy.Bundle) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prepare = fn
}

func (m *Manager) Fallback(snapshot *engine.Snapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fallback = snapshot
	if m.active.Serial == 0 && snapshot != nil {
		m.active.Label = snapshot.Version()
	}
}

func (m *Manager) Report() Report {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Report{AppliedSerial: m.active.Serial, AppliedLabel: m.active.Label, ShadowSerial: m.shadow.Serial, Error: m.failure}
}

func (m *Manager) open(envelope []byte) (*policy.Bundle, *engine.Snapshot, error) {
	bundle, err := policy.Open(envelope, m.key, m.scope)
	if err != nil {
		var refused *policy.OpenError
		if errors.As(err, &refused) {
			return nil, nil, &Refusal{Code: refused.Code, Message: refused.Message}
		}
		return nil, nil, &Refusal{Code: "ENVELOPE_INVALID", Message: err.Error()}
	}
	if bundle.Serial < 1 {
		return nil, nil, &Refusal{Code: "SERIAL_INVALID", Message: "bundle serial number is missing"}
	}
	if m.prepare != nil {
		bundle = m.prepare(bundle)
	}
	snapshot, err := engine.Compile(bundle)
	if err != nil {
		return nil, nil, &Refusal{Code: "COMPILE_FAILED", Message: "bundle could not be compiled"}
	}
	return bundle, snapshot, nil
}

func (m *Manager) write(name string, envelope []byte) error {
	if m.dir == "" {
		return nil
	}
	path := filepath.Join(m.dir, name)
	temp, err := os.CreateTemp(m.dir, name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(envelope); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

func (m *Manager) fail(err error) error {
	var refused *Refusal
	if errors.As(err, &refused) {
		m.failure = refused.Code
	} else {
		m.failure = "STORE_FAILED"
	}
	return err
}

func (m *Manager) applyActive(envelope []byte, persist bool) error {
	bundle, snapshot, err := m.open(envelope)
	if err != nil {
		return err
	}
	if bundle.Serial < m.floor || bundle.Serial == m.floor && m.active.Serial != m.floor {
		snapshot.Close()
		return &Refusal{Code: "SERIAL_STALE", Message: "bundle is older than the applied version"}
	}
	if bundle.Serial == m.active.Serial {
		snapshot.Close()
		if bundle.Version != m.active.Label {
			return &Refusal{Code: "SERIAL_REUSED", Message: "the same serial number arrived with a different version"}
		}
		return nil
	}
	if persist {
		if err := m.write(activeFile, envelope); err != nil {
			snapshot.Close()
			return err
		}
	}
	if old := m.target.Swap(snapshot); old != nil && old != m.fallback {
		m.retire(old)
	}
	m.active = Applied{Serial: bundle.Serial, Label: bundle.Version}
	m.floor = bundle.Serial
	return nil
}

func (m *Manager) withdraw() error {
	if m.active.Serial == 0 {
		return nil
	}
	if err := m.write(floorFile, []byte(strconv.FormatInt(m.floor, 10))); err != nil {
		return err
	}
	if m.dir != "" {
		os.Remove(filepath.Join(m.dir, activeFile))
	}
	if old := m.target.Swap(m.fallback); old != nil && old != m.fallback {
		m.retire(old)
	}
	m.active = Applied{}
	if m.fallback != nil {
		m.active.Label = m.fallback.Version()
	}
	return nil
}

func (m *Manager) applyShadow(envelope []byte, persist bool) error {
	bundle, snapshot, err := m.open(envelope)
	if err != nil {
		return err
	}
	if bundle.Serial == m.shadow.Serial {
		snapshot.Close()
		return nil
	}
	if persist {
		if err := m.write(shadowFile, envelope); err != nil {
			snapshot.Close()
			return err
		}
	}
	if old := m.target.SetShadow(snapshot); old != nil {
		m.retire(old)
	}
	m.shadow = Applied{Serial: bundle.Serial, Label: bundle.Version}
	return nil
}

func (m *Manager) clearShadow() {
	if m.shadow.Serial == 0 {
		return
	}
	if old := m.target.SetShadow(nil); old != nil {
		m.retire(old)
	}
	m.shadow = Applied{}
	if m.dir != "" {
		os.Remove(filepath.Join(m.dir, shadowFile))
	}
}

func (m *Manager) Restore() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dir == "" {
		return nil
	}
	if text, err := os.ReadFile(filepath.Join(m.dir, floorFile)); err == nil {
		floor, err := strconv.ParseInt(strings.TrimSpace(string(text)), 10, 64)
		if err != nil || floor < 0 {
			return m.fail(&Refusal{Code: "STORE_FAILED", Message: "stored serial number could not be read"})
		}
		m.floor = floor
	}
	data, err := os.ReadFile(filepath.Join(m.dir, activeFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return m.fail(err)
	}
	if err := m.applyActive(data, false); err != nil {
		return m.fail(err)
	}
	if data, err := os.ReadFile(filepath.Join(m.dir, shadowFile)); err == nil {
		if m.applyShadow(data, false) != nil {
			os.Remove(filepath.Join(m.dir, shadowFile))
		}
	}
	return nil
}

func (m *Manager) Apply(assignment Assignment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var first error
	switch offer := assignment.Active; {
	case offer == nil:
		if err := m.withdraw(); err != nil {
			first = m.fail(err)
		}
	case offer.Envelope != "":
		if err := m.applyActive([]byte(offer.Envelope), true); err != nil {
			first = m.fail(err)
		}
	}
	switch offer := assignment.Shadow; {
	case offer == nil:
		m.clearShadow()
	case offer.Envelope != "":
		if err := m.applyShadow([]byte(offer.Envelope), true); err != nil && first == nil {
			first = m.fail(err)
		}
	}
	if first == nil {
		m.failure = ""
	}
	return first
}

func Decode(data []byte) (Assignment, error) {
	var out Assignment
	if err := json.Unmarshal(data, &out); err != nil {
		return Assignment{}, errors.New("policy assignment could not be read")
	}
	return out, nil
}
