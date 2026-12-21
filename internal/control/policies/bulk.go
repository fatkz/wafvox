package policies

import (
	"errors"
	"net/http"
	"regexp"

	"wafcore/internal/control/core"
)

const maxAuditedRoutes = 100

var (
	bulkRouteID   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	routeModes    = map[string]bool{"observe": true, "enforce": true}
	errNoBulkWork = errors.New("no route changes mode")
)

func (s *service) bulkMode(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Revision *int64   `json:"revision"`
		Mode     string   `json:"mode"`
		Routes   []string `json:"routes"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Revision == nil || *in.Revision < 0 {
		core.Fail(w, http.StatusBadRequest, "REVISION_INVALID")
		return
	}
	if !routeModes[in.Mode] {
		core.Fail(w, http.StatusBadRequest, "MODE_INVALID")
		return
	}
	if len(in.Routes) == 0 || len(in.Routes) > maxRoutes {
		core.Fail(w, http.StatusBadRequest, "ROUTES_INVALID")
		return
	}
	wanted := make(map[string]bool, len(in.Routes))
	for _, id := range in.Routes {
		if !bulkRouteID.MatchString(id) || wanted[id] {
			core.Fail(w, http.StatusBadRequest, "ROUTES_INVALID")
			return
		}
		wanted[id] = true
	}
	summary := map[string]any{"mode": in.Mode}
	changed := 0
	var unchanged draft
	out, err := s.change(r.Context(), actor, siteID, in.Revision, "bulk_mode", "", summary, func(d *draft) error {
		found := make(map[string]bool, len(d.Routes))
		var ids []string
		for index := range d.Routes {
			route := &d.Routes[index]
			if !wanted[route.ID] {
				continue
			}
			found[route.ID] = true
			if route.Mode == in.Mode {
				continue
			}
			route.Mode = in.Mode
			ids = append(ids, route.ID)
		}
		for _, id := range in.Routes {
			if !found[id] {
				return rejectWith(http.StatusNotFound, "ROUTE_UNKNOWN", map[string]any{"route_id": id})
			}
		}
		changed = len(ids)
		if changed == 0 {
			unchanged = *d
			return errNoBulkWork
		}
		summary["changed"] = changed
		if len(ids) > maxAuditedRoutes {
			summary["route_ids_omitted"] = len(ids) - maxAuditedRoutes
			ids = ids[:maxAuditedRoutes]
		}
		summary["route_ids"] = ids
		return nil
	})
	if errors.Is(err, errNoBulkWork) {
		out, err = unchanged, nil
	}
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"changed": changed, "draft": out})
}
