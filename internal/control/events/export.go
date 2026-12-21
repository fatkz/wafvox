package events

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

var errTooLarge = errors.New("export exceeds the row limit")

var csvHeader = []string{"id", "at", "received_at", "environment_id", "site_id", "agent_id", "request_id", "decision_id", "route_id", "policy_version", "mode", "action", "would_action",
	"origin", "severity", "reason_code", "rule_id", "field", "http_status", "client_address", "session_ref", "subject_ref"}

func neutralise(cell string) string {
	if cell == "" {
		return cell
	}
	switch cell[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + cell
	}
	return cell
}

func csvRecord(e eventView) []string {
	record := []string{strconv.FormatInt(e.ID, 10), e.At.Format(time.RFC3339Nano), e.ReceivedAt.Format(time.RFC3339Nano), e.EnvironmentID, e.SiteID, e.AgentID, e.RequestID, e.DecisionID,
		e.RouteID, e.PolicyVersion, e.Mode, e.Action, e.WouldAction, e.Origin, e.Severity, e.ReasonCode, e.RuleID, e.Field, strconv.Itoa(e.HTTPStatus), e.ClientAddress, e.SessionRef, e.SubjectRef}
	for i, cell := range record {
		record[i] = neutralise(cell)
	}
	return record
}

type exportInput struct {
	Environment string `json:"environment"`
	From        string `json:"from"`
	To          string `json:"to"`
	Format      string `json:"format"`
}

func (s *service) exportCreate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in exportInput
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Format != "ndjson" && in.Format != "csv" {
		core.Fail(w, http.StatusBadRequest, "EXPORT_FORMAT_INVALID")
		return
	}
	from, errFrom := time.Parse(time.RFC3339, in.From)
	to, errTo := time.Parse(time.RFC3339, in.To)
	if errFrom != nil || errTo != nil || !from.Before(to) || to.Sub(from) > maxExportRange {
		core.Fail(w, http.StatusBadRequest, "EXPORT_RANGE_INVALID")
		return
	}
	c, environment, ok := scoped(actor, in.Environment)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "FILTER_INVALID")
		return
	}
	from, to = from.UTC(), to.UTC()
	c.add("at >= ?::timestamptz", from)
	c.add("at < ?::timestamptz", to)
	filters := map[string]any{"from": from.Format(time.RFC3339Nano), "to": to.Format(time.RFC3339Nano), "format": in.Format}
	if environment != "" {
		filters["environment"] = environment
	}
	encoded, err := json.Marshal(filters)
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "ENCODING_FAILED")
		return
	}
	now := s.app.Now().UTC()
	expires := now.Add(exportLifetime)
	var id string
	count := 0
	ctx := r.Context()
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		requester := actor.UserID
		if actor.Kind == "api_key" {
			if err := tx.QueryRow(ctx, "SELECT created_by::text FROM waf.api_keys WHERE id = $1::uuid AND org_id = $2::uuid", actor.KeyID, actor.OrgID).Scan(&requester); err != nil {
				return err
			}
		}
		var content bytes.Buffer
		table := csv.NewWriter(&content)
		if in.Format == "csv" {
			if err := table.Write(csvHeader); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, "SELECT "+eventColumns+" FROM waf.events WHERE "+c.sql()+" ORDER BY at, id LIMIT "+strconv.Itoa(s.exportMax+1), c.args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			e, err := scanEvent(rows)
			if err != nil {
				rows.Close()
				return err
			}
			count++
			if count > s.exportMax {
				rows.Close()
				return errTooLarge
			}
			if in.Format == "csv" {
				err = table.Write(csvRecord(e))
			} else {
				var line []byte
				if line, err = json.Marshal(e); err == nil {
					content.Write(line)
					content.WriteByte('\n')
				}
			}
			if err != nil {
				rows.Close()
				return err
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		table.Flush()
		if err := table.Error(); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "INSERT INTO waf.exports (org_id, requested_by, kind, filters, row_count, content, created_at, expires_at) VALUES ($1::uuid, $2::uuid, 'events', $3::jsonb, $4, $5, $6, $7) RETURNING id::text",
			actor.OrgID, requester, string(encoded), count, content.Bytes(), now, expires).Scan(&id); err != nil {
			return err
		}
		summary := map[string]any{"row_count": count}
		for k, v := range filters {
			summary[k] = v
		}
		return s.app.Audit(ctx, tx, actor, "event.export", "export", id, summary, "")
	})
	if errors.Is(err, errTooLarge) {
		core.Fail(w, http.StatusConflict, "EXPORT_TOO_LARGE")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusCreated, map[string]any{"id": id, "row_count": count, "expires_at": expires})
}

func (s *service) exportDownload(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id := r.PathValue("id")
	if !core.UUID.MatchString(id) {
		core.Fail(w, http.StatusNotFound, "EXPORT_UNKNOWN")
		return
	}
	var content []byte
	var format, environment string
	err := s.app.AsOrg(r.Context(), actor, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), "SELECT content, coalesce(filters->>'format', ''), coalesce(filters->>'environment', '') FROM waf.exports WHERE id = $1::uuid AND org_id = $2::uuid AND kind = 'events' AND expires_at > $3",
			id, actor.OrgID, s.app.Now()).Scan(&content, &format, &environment)
	})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actor.Environment != "" && actor.Environment != environment {
		core.Fail(w, http.StatusNotFound, "EXPORT_UNKNOWN")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	media, extension := "application/x-ndjson", "ndjson"
	if format == "csv" {
		media, extension = "text/csv; charset=utf-8", "csv"
	}
	core.RequestID(w)
	header := w.Header()
	header.Set("Content-Type", media)
	header.Set("Content-Disposition", `attachment; filename="events-`+id+"."+extension+`"`)
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Length", strconv.Itoa(len(content)))
	w.WriteHeader(http.StatusOK)
	w.Write(content)
}
