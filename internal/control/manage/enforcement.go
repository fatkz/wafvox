package manage

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

var haltLevels = map[string]bool{"adds": true, "all": true}

type haltView struct {
	SiteID string `json:"site_id"`
	Halted bool   `json:"halted"`
	Level  string `json:"level"`
}

func (s *service) dispatch(ctx context.Context, actor *core.Actor, siteID, kind string, build func(author string) map[string]any) (json.RawMessage, error) {
	commandID := ""
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		site, err := s.site(ctx, tx, actor, siteID)
		if err != nil {
			return err
		}
		author, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		commandID, err = s.enqueue(ctx, tx, actor, site.id, author, kind, build(author))
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.await(ctx, actor.OrgID, commandID)
}

func (s *service) switchEnforcement(w http.ResponseWriter, r *http.Request, actor *core.Actor, halting bool) {
	if !s.app.Fresh(w, actor) {
		return
	}
	var in struct {
		SiteID *string `json:"site_id"`
		Level  *string `json:"level"`
		Reason *string `json:"reason"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	level := str(in.Level)
	if halting && !haltLevels[level] || !halting && in.Level != nil && !haltLevels[level] {
		core.Fail(w, http.StatusBadRequest, "LEVEL_INVALID")
		return
	}
	reason, valid := reasonOf(in.Reason)
	if !valid {
		core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
		return
	}
	kind, out := "enforcement.resume", haltView{SiteID: str(in.SiteID)}
	if halting {
		kind, out.Halted, out.Level = "enforcement.halt", true, level
	}
	ctx := r.Context()
	raw, err := s.dispatch(ctx, actor, out.SiteID, kind, func(author string) map[string]any {
		if halting {
			return map[string]any{"level": level, "reason": reason, "actor": author}
		}
		return map[string]any{"actor": author}
	})
	if failed(w, err) {
		return
	}
	var answer struct {
		Previous string `json:"previous"`
	}
	if err := parse(raw, &answer); failed(w, err) {
		return
	}
	if !haltLevels[answer.Previous] {
		answer.Previous = ""
	}
	ctx = context.WithoutCancel(ctx)
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		return s.app.Audit(ctx, tx, actor, kind, "site", out.SiteID, map[string]any{"site_id": out.SiteID, "previous_level": answer.Previous, "level": out.Level}, reason)
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) haltEnforcement(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	s.switchEnforcement(w, r, actor, true)
}

func (s *service) resumeEnforcement(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	s.switchEnforcement(w, r, actor, false)
}

func (s *service) enforcementStatus(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	raw, err := s.dispatch(r.Context(), actor, r.URL.Query().Get("site_id"), "enforcement.stats", func(string) map[string]any { return map[string]any{} })
	if failed(w, err) {
		return
	}
	var out map[string]json.RawMessage
	if err := parse(raw, &out); failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, raw)
}
