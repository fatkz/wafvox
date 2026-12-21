package manage

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/waf"
)

func (s *service) discoverResources(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "CONNECTOR_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Settings map[string]string `json:"settings"`
	}
	if !decodeOptional(w, r, &in) {
		return
	}
	ctx := r.Context()
	var commandID string
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		c, err := s.find(ctx, tx, actor, id, false)
		if err != nil {
			return err
		}
		latest, err := s.revision(ctx, tx, id, c.LatestVersion)
		if err != nil {
			return err
		}
		profile, known := s.profiles[c.Provider]
		if !known {
			return reject(http.StatusBadRequest, "PROVIDER_UNKNOWN")
		}
		providers := waf.Discoverable()
		found := false
		for _, name := range providers {
			found = found || name == profile.ID
		}
		if !found {
			core.JSON(w, http.StatusOK, waf.Discovery{Resources: []waf.Resource{}, Issues: []waf.Limit{{Code: "DISCOVERY_NOT_SUPPORTED", Detail: "This provider does not support resource discovery; type the resource identifiers."}}, Truncated: false})
			return nil
		}
		settings := in.Settings
		if settings == nil {
			settings = latest.Settings
		}
		author, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		commandID, err = s.enqueue(ctx, tx, actor, c.SiteID, author, "connector.discover", map[string]any{"provider": profile.ID, "settings": settings})
		return err
	})
	if failed(w, err) || commandID == "" {
		return
	}
	raw, err := s.await(ctx, actor.OrgID, commandID)
	if failed(w, err) {
		return
	}
	var answer waf.Discovery
	if err := parse(raw, &answer); failed(w, err) {
		return
	}
	if answer.Resources == nil {
		answer.Resources = []waf.Resource{}
	}
	if answer.Issues == nil {
		answer.Issues = []waf.Limit{}
	}
	core.JSON(w, http.StatusOK, answer)
}

func (s *service) discoverProviders(w http.ResponseWriter, _ *http.Request, _ *core.Actor) {
	providers := waf.Discoverable()
	core.JSON(w, http.StatusOK, map[string]any{"providers": providers})
}

func (s *service) registerDesigner(mux *http.ServeMux) {
	s.designer(mux)
	if mux != nil {
		mux.HandleFunc("POST "+base+"/connectors/{id}/discover", s.app.Scoped(core.ConnectorWrite, s.discoverResources))
		mux.HandleFunc("GET "+base+"/discovery/providers", s.app.Scoped(core.ConnectorRead, s.discoverProviders))
	}
}
