package events

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const maxDisputeNote = 500

type disputeView struct {
	Note string    `json:"note"`
	By   string    `json:"by"`
	At   time.Time `json:"at"`
}

type DisputeCount struct {
	SiteID  string
	RouteID string
	Count   int64
	First   time.Time
	Last    time.Time
}

func eventID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func loadEvent(ctx context.Context, tx pgx.Tx, actor *core.Actor, id int64) (eventView, bool, error) {
	query := "SELECT " + eventColumns + " FROM waf.events WHERE org_id = $1::uuid AND id = $2"
	args := []any{actor.OrgID, id}
	if actor.Environment != "" {
		query += " AND environment_id = $3::uuid"
		args = append(args, actor.Environment)
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return eventView{}, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return eventView{}, false, rows.Err()
	}
	e, err := scanEvent(rows)
	return e, err == nil, err
}

func loadDispute(ctx context.Context, tx pgx.Tx, org string, id int64) (*disputeView, error) {
	var view disputeView
	err := tx.QueryRow(ctx, "SELECT note, disputed_by::text, disputed_at FROM waf.event_disputes WHERE org_id = $1::uuid AND event_id = $2", org, id).Scan(&view.Note, &view.By, &view.At)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	view.At = view.At.UTC()
	return &view, nil
}

func (s *service) detail(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := eventID(r)
	if !ok {
		core.Fail(w, http.StatusNotFound, "EVENT_UNKNOWN")
		return
	}
	var event eventView
	var dispute *disputeView
	found := false
	err := s.app.AsOrg(r.Context(), actor, func(tx pgx.Tx) error {
		var err error
		event, found, err = loadEvent(r.Context(), tx, actor, id)
		if err != nil || !found {
			return err
		}
		dispute, err = loadDispute(r.Context(), tx, actor.OrgID, id)
		return err
	})
	switch {
	case err != nil:
		unavailable(w)
	case !found:
		core.Fail(w, http.StatusNotFound, "EVENT_UNKNOWN")
	default:
		core.JSON(w, http.StatusOK, map[string]any{"event": event, "dispute": dispute})
	}
}

func (s *service) dispute(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := eventID(r)
	if !ok {
		core.Fail(w, http.StatusNotFound, "EVENT_UNKNOWN")
		return
	}
	var in struct {
		Note string `json:"note"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	note := strings.TrimSpace(in.Note)
	if utf8.RuneCountInString(note) > maxDisputeNote || !utf8.ValidString(note) || strings.ContainsAny(note, "\x00") {
		core.Fail(w, http.StatusBadRequest, "NOTE_INVALID")
		return
	}
	if actor.Kind != "user" || actor.UserID == "" {
		core.Fail(w, http.StatusForbidden, "PERMISSION_DENIED")
		return
	}
	found, refusal, created := false, false, false
	var dispute *disputeView
	now := s.app.Now()
	err := s.app.AsOrg(r.Context(), actor, func(tx pgx.Tx) error {
		event, ok, err := loadEvent(r.Context(), tx, actor, id)
		if err != nil || !ok {
			return err
		}
		found = true
		refusal = event.Action != "allow" || event.WouldAction != "allow"
		if !refusal {
			return nil
		}
		tag, err := tx.Exec(r.Context(), `INSERT INTO waf.event_disputes (org_id, event_id, site_id, route_id, reason_code, field, note, disputed_by, disputed_at)
			VALUES ($1::uuid, $2, $3::uuid, $4, $5, $6, $7, $8::uuid, $9) ON CONFLICT (org_id, event_id) DO NOTHING`,
			actor.OrgID, id, event.SiteID, event.RouteID, event.ReasonCode, event.Field, note, actor.UserID, now)
		if err != nil {
			return err
		}
		created = tag.RowsAffected() == 1
		if created {
			summary := map[string]any{"route_id": event.RouteID, "reason_code": event.ReasonCode, "field": event.Field, "site_id": event.SiteID}
			if err := s.app.Audit(r.Context(), tx, actor, "event.dispute", "event", strconv.FormatInt(id, 10), summary, note); err != nil {
				return err
			}
		}
		dispute, err = loadDispute(r.Context(), tx, actor.OrgID, id)
		return err
	})
	switch {
	case err != nil:
		unavailable(w)
	case !found:
		core.Fail(w, http.StatusNotFound, "EVENT_UNKNOWN")
	case !refusal:
		core.Fail(w, http.StatusConflict, "EVENT_NOT_A_REFUSAL")
	case created:
		core.JSON(w, http.StatusCreated, map[string]any{"dispute": dispute})
	default:
		core.JSON(w, http.StatusOK, map[string]any{"dispute": dispute})
	}
}

func DisputeCounts(ctx context.Context, app *core.App, org string, since time.Time) ([]DisputeCount, error) {
	var out []DisputeCount
	err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT site_id::text, route_id, count(*), min(disputed_at), max(disputed_at) FROM waf.event_disputes
			WHERE org_id = $1::uuid AND disputed_at >= $2 GROUP BY site_id, route_id ORDER BY site_id, route_id LIMIT 200`, org, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item DisputeCount
			if err := rows.Scan(&item.SiteID, &item.RouteID, &item.Count, &item.First, &item.Last); err != nil {
				return err
			}
			item.First, item.Last = item.First.UTC(), item.Last.UTC()
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}
