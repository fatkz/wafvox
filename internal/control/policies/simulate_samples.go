package policies

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/internal/policy"
)

const (
	defaultTrySamples = 20
	maxTrySamples     = 50
	trySampleScan     = 4
)

type trySample struct {
	ID         string         `json:"id"`
	RouteID    string         `json:"route_id"`
	At         string         `json:"at"`
	Redactions int            `json:"redactions"`
	Truncated  bool           `json:"truncated"`
	Field      trySampleField `json:"field"`
	Request    probe          `json:"request"`
}

type trySampleField struct {
	Name     string `json:"name"`
	Location string `json:"location"`
}

func samplePath(route string, field aisample.Field, value string) (string, bool) {
	parts := strings.Split(route, "/")
	placed := false
	for index, part := range parts {
		if !strings.HasPrefix(part, "{") || !strings.HasSuffix(part, "}") {
			continue
		}
		if field.Location != "path" || part != "{"+field.Name+"}" || placed {
			return "", false
		}
		if value == "" || strings.ContainsAny(value, "/?#%") || strings.ContainsFunc(value, unicode.IsControl) {
			return "", false
		}
		parts[index] = value
		placed = true
	}
	return strings.Join(parts, "/"), placed == (field.Location == "path")
}

func sampleProbe(sample aisample.Sample) (probe, bool) {
	field, outline := sample.Field, sample.Outline
	if !slices.Contains(policy.Methods, outline.Method) || len(outline.Files) > 0 || outline.BodyKind == policy.BodyMultipart {
		return probe{}, false
	}
	for _, shape := range outline.Params {
		if shape.Name != field.Name || shape.Location != field.Location {
			return probe{}, false
		}
	}
	path, ok := samplePath(outline.Route, field, sample.Excerpt)
	if !ok {
		return probe{}, false
	}
	out := probe{Method: outline.Method, Path: path, Query: []pair{}}
	switch field.Location {
	case "path":
	case "query":
		if outline.BodyBytes > 0 {
			return probe{}, false
		}
		out.Query = []pair{{Name: field.Name, Value: sample.Excerpt}}
	case "body":
		if strings.ContainsAny(field.Name, ".[]") {
			return probe{}, false
		}
		switch outline.BodyKind {
		case "json":
			out.ContentType = jsonMedia
		case "form":
			out.ContentType = formMedia
		default:
			return probe{}, false
		}
		body, err := json.Marshal(map[string]string{field.Name: sample.Excerpt})
		if err != nil {
			return probe{}, false
		}
		out.Body = body
	default:
		return probe{}, false
	}
	if field.Location == "path" && outline.BodyBytes > 0 {
		return probe{}, false
	}
	check := out
	if !check.valid() {
		return probe{}, false
	}
	return out, true
}

func (s *service) simulationSamples(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	limit := defaultTrySamples
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			core.Fail(w, http.StatusBadRequest, "LIMIT_INVALID")
			return
		}
		limit = min(parsed, maxTrySamples)
	}
	ctx := r.Context()
	var raws [][]byte
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			return err
		}
		if _, err := s.site(ctx, tx, actor, siteID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.sample FROM waf.ai_samples a WHERE a.org_id = $1::uuid AND a.site_id = $2
			ORDER BY a.seq DESC LIMIT $3`, actor.OrgID, siteID, limit*trySampleScan)
		if err != nil {
			return err
		}
		raws, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
		return err
	})
	if failed(w, err) {
		return
	}
	items := make([]trySample, 0, limit)
	for _, raw := range raws {
		if len(items) == limit {
			break
		}
		var sample aisample.Sample
		if json.Unmarshal(raw, &sample) != nil || sample.RouteID == "" {
			continue
		}
		request, ok := sampleProbe(sample)
		if !ok {
			continue
		}
		items = append(items, trySample{
			ID: sample.ID, RouteID: sample.RouteID, At: stamp(sample.At), Redactions: sample.Redactions, Truncated: sample.Truncated,
			Field: trySampleField{Name: sample.Field.Name, Location: sample.Field.Location}, Request: request,
		})
	}
	core.JSON(w, http.StatusOK, map[string]any{"items": items})
}
