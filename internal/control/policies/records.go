package policies

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/engine"
)

type record struct {
	Name         string `json:"name"`
	Request      probe  `json:"request"`
	ExpectAction string `json:"expect_action"`
	ExpectReason string `json:"expect_reason"`
	CreatedBy    string `json:"created_by"`
	CreatedAt    string `json:"created_at"`
}

type failure struct {
	Name           string `json:"name"`
	Expected       string `json:"expected"`
	ExpectedReason string `json:"expected_reason,omitempty"`
	GotAction      string `json:"got_action"`
	GotReason      string `json:"got_reason"`
}

type summary struct {
	Total  int       `json:"total"`
	Passed int       `json:"passed"`
	Failed []failure `json:"failed"`
}

var reasonShape = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,99}$`)

func recordName(r *http.Request) (string, bool) {
	raw := r.PathValue("name")
	name, ok := plain(raw, 1, maxNameLength)
	return name, ok && name == raw
}

func loadRecords(ctx context.Context, tx pgx.Tx, siteID string) ([]record, error) {
	rows, err := tx.Query(ctx, "SELECT t.name, t.request, t.expect_action, t.expect_reason, t.created_by::text, t.created_at FROM waf.policy_tests t WHERE t.site_id = $1 ORDER BY t.name LIMIT $2", siteID, maxTests)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []record{}
	for rows.Next() {
		var item record
		var raw []byte
		var created time.Time
		if err := rows.Scan(&item.Name, &raw, &item.ExpectAction, &item.ExpectReason, &item.CreatedBy, &created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &item.Request); err != nil {
			return nil, err
		}
		item.CreatedAt = stamp(created)
		items = append(items, item)
	}
	return items, rows.Err()
}

func evaluate(snapshot *engine.Snapshot, host string, items []record) summary {
	out := summary{Total: len(items), Failed: []failure{}}
	for index := range items {
		item := &items[index]
		miss := failure{Name: item.Name, Expected: item.ExpectAction, ExpectedReason: item.ExpectReason, GotReason: "REQUEST_INVALID"}
		if item.Request.valid() {
			got := judge(snapshot, &item.Request, host)
			if got.Action == item.ExpectAction && (item.ExpectReason == "" || got.ReasonCode == item.ExpectReason) {
				out.Passed++
				continue
			}
			miss.GotAction, miss.GotReason = got.Action, got.ReasonCode
		}
		out.Failed = append(out.Failed, miss)
	}
	return out
}

func (s *service) putTest(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Request      *probe  `json:"request"`
		ExpectAction *string `json:"expect_action"`
		ExpectReason *string `json:"expect_reason"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	name, ok := recordName(r)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	if in.Request == nil || !in.Request.valid() {
		core.Fail(w, http.StatusBadRequest, "REQUEST_INVALID")
		return
	}
	if in.ExpectAction == nil || *in.ExpectAction != engine.ActionAllow && *in.ExpectAction != engine.ActionBlock {
		core.Fail(w, http.StatusBadRequest, "EXPECT_ACTION_INVALID")
		return
	}
	reason := ""
	if in.ExpectReason != nil {
		reason = *in.ExpectReason
	}
	if reason != "" && !reasonShape.MatchString(reason) {
		core.Fail(w, http.StatusBadRequest, "EXPECT_REASON_INVALID")
		return
	}
	in.Request.Name = ""
	request, err := json.Marshal(in.Request)
	if err != nil {
		core.Fail(w, http.StatusBadRequest, "REQUEST_INVALID")
		return
	}
	ctx := r.Context()
	out := record{Name: name, Request: *in.Request, ExpectAction: *in.ExpectAction, ExpectReason: reason}
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, true); err != nil {
			return err
		}
		known, count := false, 0
		if err := tx.QueryRow(ctx, "SELECT count(*), coalesce(bool_or(t.name = $2), false) FROM waf.policy_tests t WHERE t.site_id = $1", siteID, name).Scan(&count, &known); err != nil {
			return err
		}
		if !known && count >= maxTests {
			return reject(http.StatusConflict, "TEST_LIMIT")
		}
		user, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		id := ""
		var created time.Time
		err = tx.QueryRow(ctx, `INSERT INTO waf.policy_tests AS t (org_id, site_id, name, request, expect_action, expect_reason, created_by, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (site_id, name) DO UPDATE SET request = excluded.request, expect_action = excluded.expect_action, expect_reason = excluded.expect_reason
			RETURNING t.id::text, t.created_by::text, t.created_at`, actor.OrgID, siteID, name, request, out.ExpectAction, reason, user, s.app.Now()).Scan(&id, &out.CreatedBy, &created)
		if err != nil {
			return err
		}
		out.CreatedAt = stamp(created)
		return s.app.Audit(ctx, tx, actor, "policy.test_save", "policy_test", id, map[string]any{"site_id": siteID, "name": name, "expect_action": out.ExpectAction, "replaced": known}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) listTests(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	var items []record
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, false); err != nil {
			return err
		}
		found, err := loadRecords(ctx, tx, siteID)
		items = found
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, items)
}

func (s *service) deleteTest(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	name, ok := recordName(r)
	if !ok {
		core.Fail(w, http.StatusNotFound, "TEST_UNKNOWN")
		return
	}
	ctx := r.Context()
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := s.site(ctx, tx, actor, siteID, true); err != nil {
			return err
		}
		id := ""
		err := tx.QueryRow(ctx, "DELETE FROM waf.policy_tests t WHERE t.site_id = $1 AND t.name = $2 RETURNING t.id::text", siteID, name).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusNotFound, "TEST_UNKNOWN")
		}
		if err != nil {
			return err
		}
		return s.app.Audit(ctx, tx, actor, "policy.test_delete", "policy_test", id, map[string]any{"site_id": siteID, "name": name}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"name": name, "deleted": true})
}
