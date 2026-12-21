package policies

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const (
	unseenRetention     = 7 * 24 * time.Hour
	maxUnseenTemplates  = 500
	maxUnseenLoss       = 1 << 40
	unseenIngestWindow  = time.Minute
	unseenIngestRounds  = 30
	unseenRetentionDays = int(unseenRetention / (24 * time.Hour))
	minUnseenEvidence   = 3
)

type unseenItemView struct {
	learned
	Covered bool `json:"covered"`
}

type unseenView struct {
	WindowDays int              `json:"window_days"`
	Templates  int              `json:"templates"`
	Items      []unseenItemView `json:"items"`
	Dropped    int64            `json:"dropped"`
	Overflow   int64            `json:"overflow"`
	Skipped    int64            `json:"skipped"`
	Since      *string          `json:"since"`
}

func (s *service) unseenIngest(w http.ResponseWriter, r *http.Request, identity *core.AgentIdentity) {
	allowed, err := s.app.Attempt(r.Context(), "policy-unseen:"+identity.AgentID, unseenIngestWindow, unseenIngestRounds)
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
		return
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "UNSEEN_RATE_LIMITED")
		return
	}
	var in struct {
		Shapes   []unseenShape `json:"shapes"`
		Dropped  int64         `json:"dropped"`
		Overflow int64         `json:"overflow"`
		Skipped  int64         `json:"skipped"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if len(in.Shapes) > maxUnseenTemplates || in.Dropped < 0 || in.Dropped > maxUnseenLoss || in.Overflow < 0 || in.Overflow > maxUnseenLoss || in.Skipped < 0 || in.Skipped > maxUnseenLoss {
		core.Fail(w, http.StatusBadRequest, "UNSEEN_INVALID")
		return
	}
	shapes := make([]unseenShape, 0, len(in.Shapes))
	skipped := in.Skipped
	for _, raw := range in.Shapes {
		shape, ok := cleanShape(raw)
		if !ok {
			core.Fail(w, http.StatusBadRequest, "UNSEEN_INVALID")
			return
		}
		if shape.Hits < minUnseenEvidence {
			skipped += int64(shape.Hits)
			continue
		}
		shapes = append(shapes, shape)
	}
	shapes = learnCollapse(shapes)
	ctx := r.Context()
	recorded := 0
	err = s.app.AsAgent(ctx, identity, func(tx pgx.Tx) error {
		now := s.app.Now().UTC()
		cutoff := now.Add(-unseenRetention)
		if _, err := tx.Exec(ctx, "DELETE FROM waf.unseen_requests WHERE site_id = $1 AND last_seen < $2", identity.SiteID, cutoff); err != nil {
			return err
		}
		stored := 0
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM waf.unseen_requests WHERE site_id = $1", identity.SiteID).Scan(&stored); err != nil {
			return err
		}
		overflow := in.Overflow
		for _, shape := range shapes {
			var raw []byte
			err := tx.QueryRow(ctx, "SELECT u.shape FROM waf.unseen_requests u WHERE u.site_id = $1 AND u.method = $2 AND u.path = $3 FOR UPDATE", identity.SiteID, shape.Method, shape.Path).Scan(&raw)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				if stored >= maxUnseenTemplates {
					weakest, err := evictWeakest(ctx, tx, identity.SiteID, shape.Hits)
					if err != nil {
						return err
					}
					if weakest == 0 {
						overflow += int64(shape.Hits)
						continue
					}
					overflow += weakest
					break
				}
				stored++
			case err != nil:
				return err
			default:
				var known unseenShape
				if err := json.Unmarshal(raw, &known); err != nil {
					return err
				}
				known.Method, known.Path = shape.Method, shape.Path
				learnCombine(&known, shape)
				known.Hits = min(known.Hits, maxUnseenHits)
				shape = known
			}
			encoded, err := json.Marshal(shape)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO waf.unseen_requests AS u (org_id, site_id, method, path, hits, shape, first_seen, last_seen) VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
				ON CONFLICT (org_id, site_id, method, path) DO UPDATE SET hits = excluded.hits, shape = excluded.shape, last_seen = excluded.last_seen`,
				identity.OrgID, identity.SiteID, shape.Method, shape.Path, int64(shape.Hits), encoded, now); err != nil {
				return err
			}
			recorded++
		}
		_, err := tx.Exec(ctx, `INSERT INTO waf.unseen_losses AS l (org_id, site_id, dropped, overflow, skipped, since) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (org_id, site_id) DO UPDATE SET
				dropped = CASE WHEN l.since < $7 THEN excluded.dropped ELSE least(l.dropped + excluded.dropped, $8) END,
				overflow = CASE WHEN l.since < $7 THEN excluded.overflow ELSE least(l.overflow + excluded.overflow, $8) END,
				skipped = CASE WHEN l.since < $7 THEN excluded.skipped ELSE least(l.skipped + excluded.skipped, $8) END,
				since = CASE WHEN l.since < $7 THEN excluded.since ELSE l.since END`,
			identity.OrgID, identity.SiteID, in.Dropped, overflow, skipped, now, cutoff, int64(maxUnseenLoss))
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]int{"recorded": recorded})
}

func evictWeakest(ctx context.Context, tx pgx.Tx, siteID string, stronger uint64) (int64, error) {
	var method, path string
	var hits int64
	err := tx.QueryRow(ctx, "SELECT u.method, u.path, u.hits FROM waf.unseen_requests u WHERE u.site_id = $1 ORDER BY u.hits, u.last_seen LIMIT 1 FOR UPDATE", siteID).Scan(&method, &path, &hits)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && uint64(hits) >= stronger {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(ctx, "DELETE FROM waf.unseen_requests WHERE site_id = $1 AND method = $2 AND path = $3", siteID, method, path)
	return hits, err
}

func CleanupUnseen(ctx context.Context, app *core.App) (int64, error) {
	var removed int64
	err := app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.unseen_cleanup($1, $2::interval)", app.Now(), strconv.FormatInt(int64(unseenRetention/time.Second), 10)+" seconds").Scan(&removed)
	})
	return removed, err
}

func (s *service) unseenRoutes(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	out := unseenView{WindowDays: unseenRetentionDays, Items: []unseenItemView{}}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		target, err := s.site(ctx, tx, actor, siteID, false)
		if err != nil {
			return err
		}
		now := s.app.Now().UTC()
		cutoff := now.Add(-unseenRetention)
		rows, err := tx.Query(ctx, "SELECT u.shape FROM waf.unseen_requests u WHERE u.site_id = $1 AND u.last_seen >= $2 ORDER BY u.hits DESC, u.method, u.path LIMIT $3", siteID, cutoff, maxUnseenTemplates)
		if err != nil {
			return err
		}
		shapes := []unseenShape{}
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				return err
			}
			var shape unseenShape
			if err := json.Unmarshal(raw, &shape); err != nil {
				rows.Close()
				return err
			}
			shapes = append(shapes, shape)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		out.Templates = len(shapes)
		var since time.Time
		err = tx.QueryRow(ctx, "SELECT l.dropped, l.overflow, l.skipped, l.since FROM waf.unseen_losses l WHERE l.site_id = $1 AND l.since >= $2", siteID, cutoff).
			Scan(&out.Dropped, &out.Overflow, &out.Skipped, &since)
		switch {
		case err == nil:
			out.Since = stampOptional(&since)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		current, err := loadDraft(ctx, tx, siteID)
		if err != nil {
			return err
		}
		taken := map[string]bool{}
		for _, route := range current.Routes {
			taken[route.ID] = true
		}
		learnedRoutes := suggestRoutes(shapes, taken)
		var covered func(method, path string) bool
		if len(current.Routes) > 0 {
			if snap, err := s.compile(target.bundle(actor.OrgID, &current, 0, now)); err == nil {
				covered = func(method, path string) bool {
					_, located := snap.Locate(method, path)
					return located
				}
			}
		}
		for _, item := range learnedRoutes {
			view := unseenItemView{learned: item}
			if covered != nil {
				view.Covered = covered(item.Method, unseenSample(item.Path))
			}
			out.Items = append(out.Items, view)
		}
		return nil
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}
