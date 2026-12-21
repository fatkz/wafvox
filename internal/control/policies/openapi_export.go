package policies

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/openapi"
	"wafcore/internal/policy"
)

func (s *service) exportOpenAPI(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	query := r.URL.Query()
	format := query.Get("format")
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "yaml" {
		core.Fail(w, http.StatusBadRequest, "FORMAT_INVALID")
		return
	}
	versionID := query.Get("version")
	if versionID != "" && !core.UUID.MatchString(versionID) {
		core.Fail(w, http.StatusNotFound, "VERSION_UNKNOWN")
		return
	}
	ctx := r.Context()
	var routes []policy.Route
	meta := openapi.Meta{Format: format}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		target, err := s.site(ctx, tx, actor, siteID, false)
		if err != nil {
			return err
		}
		meta.Title, meta.Site = target.hostname, target.hostname
		if versionID == "" {
			current, err := loadDraft(ctx, tx, siteID)
			if err != nil {
				return err
			}
			routes = current.Routes
			meta.Source, meta.Revision = "draft", current.Revision
			meta.Version = "draft-" + strconv.FormatInt(current.Revision, 10)
			return nil
		}
		var raw []byte
		found, err := findVersion(ctx, tx, siteID, versionID, ", v.bundle", &raw)
		if err != nil {
			return err
		}
		var bundle policy.Bundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return err
		}
		routes = bundle.Routes
		meta.Source, meta.Label, meta.Version = "version", found.Label, found.Label
		return nil
	})
	if failed(w, err) {
		return
	}
	document, err := openapi.Export(routes, meta)
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "ENCODING_FAILED")
		return
	}
	core.RequestID(w)
	header := w.Header()
	extension := ".json"
	header.Set("Content-Type", "application/json; charset=utf-8")
	if format == "yaml" {
		extension = ".yaml"
		header.Set("Content-Type", "application/yaml; charset=utf-8")
	}
	header.Set("Content-Disposition", `attachment; filename="`+meta.Site+"-"+meta.Version+".openapi"+extension+`"`)
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(document)
}
