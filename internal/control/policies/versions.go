package policies

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

type version struct {
	ID          string  `json:"id"`
	Serial      int64   `json:"serial"`
	Label       string  `json:"label"`
	State       string  `json:"state"`
	Source      string  `json:"source"`
	Note        string  `json:"note"`
	CreatedBy   string  `json:"created_by"`
	CreatedAt   string  `json:"created_at"`
	Checksum    string  `json:"checksum"`
	Routes      int     `json:"routes"`
	Learning    bool    `json:"learning"`
	RollbackOf  *string `json:"rollback_of"`
	TestedAt    *string `json:"tested_at"`
	ApprovedBy  *string `json:"approved_by"`
	ApprovedAt  *string `json:"approved_at"`
	ActivatedAt *string `json:"activated_at"`
}

type versionDetail struct {
	version
	Bundle      json.RawMessage `json:"bundle"`
	TestSummary json.RawMessage `json:"test_summary"`
}

type testedVersion struct {
	version
	TestSummary summary `json:"test_summary"`
}

const versionColumns = "v.id::text, v.serial, v.label, v.state, v.source, v.note, v.created_by::text, v.created_at, v.checksum, jsonb_array_length(v.bundle->'routes'), coalesce(v.bundle->'site'->'learning' = 'true'::jsonb, false), v.rollback_of::text, v.tested_at, v.approved_by::text, v.approved_at, v.activated_at"

func scanVersion(row pgx.Row, extra ...any) (version, error) {
	var out version
	var created time.Time
	var tested, approved, activated *time.Time
	targets := append([]any{&out.ID, &out.Serial, &out.Label, &out.State, &out.Source, &out.Note, &out.CreatedBy, &created, &out.Checksum, &out.Routes, &out.Learning, &out.RollbackOf, &tested, &out.ApprovedBy, &approved, &activated}, extra...)
	if err := row.Scan(targets...); err != nil {
		return out, err
	}
	out.CreatedAt = stamp(created)
	out.TestedAt = stampOptional(tested)
	out.ApprovedAt = stampOptional(approved)
	out.ActivatedAt = stampOptional(activated)
	return out, nil
}

func findVersion(ctx context.Context, tx pgx.Tx, siteID, id, columns string, extra ...any) (version, error) {
	out, err := scanVersion(tx.QueryRow(ctx, "SELECT "+versionColumns+columns+" FROM waf.policy_versions v WHERE v.id = $1 AND v.site_id = $2", id, siteID), extra...)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, reject(http.StatusNotFound, "VERSION_UNKNOWN")
	}
	return out, err
}

func move(ctx context.Context, tx pgx.Tx, id, assignments string, args ...any) (version, error) {
	return scanVersion(tx.QueryRow(ctx, "UPDATE waf.policy_versions AS v SET "+assignments+" WHERE v.id = $1 RETURNING "+versionColumns, append([]any{id}, args...)...))
}

func nextSerial(ctx context.Context, tx pgx.Tx, siteID string) (int64, error) {
	var serial int64
	err := tx.QueryRow(ctx, "SELECT coalesce(max(v.serial), 0) + 1 FROM waf.policy_versions v WHERE v.site_id = $1", siteID).Scan(&serial)
	return serial, err
}

type issue struct {
	state      string
	source     string
	note       string
	user       string
	rollbackOf *string
	activated  *time.Time
}

func (s *service) store(ctx context.Context, tx pgx.Tx, siteID string, bundle *policy.Bundle, meta issue) (version, error) {
	envelope, err := policy.Sign(s.signer, bundle)
	if err != nil {
		return version{}, uncompilable(http.StatusConflict, "DRAFT_INVALID", err)
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		return version{}, err
	}
	sum := sha256.Sum256(envelope)
	return scanVersion(tx.QueryRow(ctx, `INSERT INTO waf.policy_versions AS v (org_id, site_id, serial, label, bundle, envelope, checksum, state, source, rollback_of, note, created_by, created_at, activated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING `+versionColumns,
		bundle.Tenant, siteID, bundle.Serial, bundle.Version, payload, envelope, hex.EncodeToString(sum[:]), meta.state, meta.source, meta.rollbackOf, meta.note, meta.user, bundle.IssuedAt, meta.activated))
}

func (s *service) build(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Note *string `json:"note"`
	}
	if !decodeOptional(w, r, &in) {
		return
	}
	note := ""
	if in.Note != nil {
		if note, ok = plain(*in.Note, 0, maxNoteLength); !ok {
			core.Fail(w, http.StatusBadRequest, "NOTE_INVALID")
			return
		}
	}
	if s.signer == nil {
		core.Fail(w, http.StatusServiceUnavailable, "SIGNER_UNAVAILABLE")
		return
	}
	ctx := r.Context()
	var out version
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		target, err := s.site(ctx, tx, actor, siteID, true)
		if err != nil {
			return err
		}
		current, err := loadDraft(ctx, tx, siteID)
		if err != nil {
			return err
		}
		if len(current.Routes) == 0 && !current.Learning {
			return reject(http.StatusConflict, "DRAFT_EMPTY")
		}
		serial, err := nextSerial(ctx, tx, siteID)
		if err != nil {
			return err
		}
		bundle := target.bundle(actor.OrgID, &current, serial, s.app.Now())
		if _, err := s.compile(bundle); err != nil {
			return uncompilable(http.StatusConflict, "DRAFT_INVALID", err)
		}
		user, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		if out, err = s.store(ctx, tx, siteID, bundle, issue{state: stateBuilt, source: "draft", note: note, user: user}); err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "policy.build", "policy_version", out.ID, map[string]any{"site_id": siteID, "serial": out.Serial, "label": out.Label, "routes": out.Routes, "draft_revision": current.Revision}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

func (s *service) listVersions(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	limits, ok := paging(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	items := []version{}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+versionColumns+` FROM waf.policy_versions v WHERE v.site_id = $1
			AND ($2 = '' OR v.serial < (SELECT c.serial FROM waf.policy_versions c WHERE c.id = nullif($2, '')::uuid AND c.site_id = v.site_id))
			ORDER BY v.serial DESC LIMIT $3`, siteID, limits.after, limits.limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanVersion(rows)
			if err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, items)
}

func (s *service) getVersion(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, versionID, ok := versionPath(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var out versionDetail
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, false); err != nil {
			return err
		}
		var bundle, tests []byte
		found, err := findVersion(ctx, tx, siteID, versionID, ", v.bundle, v.test_summary", &bundle, &tests)
		out = versionDetail{version: found, Bundle: bundle, TestSummary: tests}
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) runTests(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, versionID, ok := versionPath(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var out testedVersion
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		target, err := s.site(ctx, tx, actor, siteID, true)
		if err != nil {
			return err
		}
		var raw []byte
		found, err := findVersion(ctx, tx, siteID, versionID, ", v.bundle", &raw)
		if err != nil {
			return err
		}
		if found.State != stateBuilt && found.State != stateTested {
			return reject(http.StatusConflict, "STATE_INVALID")
		}
		items, err := loadRecords(ctx, tx, siteID)
		if err != nil {
			return err
		}
		var bundle policy.Bundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return err
		}
		if len(items) == 0 && (len(bundle.Routes) > 0 || !bundle.Site.Learning) {
			return reject(http.StatusConflict, "NO_TESTS")
		}
		rules, err := s.compile(&bundle)
		if err != nil {
			return uncompilable(http.StatusConflict, "VERSION_INVALID", err)
		}
		out.TestSummary = evaluate(rules, target.hostname, items)
		encoded, err := json.Marshal(out.TestSummary)
		if err != nil {
			return err
		}
		state := stateBuilt
		if len(out.TestSummary.Failed) == 0 {
			state = stateTested
		}
		if out.version, err = move(ctx, tx, versionID, "test_summary = $2, tested_at = $3, state = $4", encoded, s.app.Now(), state); err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "policy.test", "policy_version", versionID, map[string]any{"site_id": siteID, "serial": out.Serial, "label": out.Label, "total": out.TestSummary.Total, "passed": out.TestSummary.Passed, "failed": len(out.TestSummary.Failed)}, "")
	})
	if failed(w, err) {
		return
	}
	if len(out.TestSummary.Failed) > 0 {
		refuse(w, http.StatusConflict, "TESTS_FAILED", map[string]any{"test_summary": out.TestSummary})
		return
	}
	core.JSON(w, http.StatusOK, out)
}
