package manage

import (
	"encoding/json"
	"net/http"

	"wafcore/internal/control/core"
	"wafcore/internal/waf/custom"
)

func (s *service) designer(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	mux.HandleFunc("GET "+base+"/designer/rules", s.app.Scoped(core.ConnectorRead, s.designerRules))
	mux.HandleFunc("POST "+base+"/designer/validate", s.app.Scoped(core.ConnectorWrite, s.designerValidate))
	mux.HandleFunc("POST "+base+"/designer/export", s.app.Scoped(core.ConnectorRead, s.designerExport))
	mux.HandleFunc("POST "+base+"/designer/import", s.app.Scoped(core.ConnectorWrite, s.designerImport))
	mux.HandleFunc("POST "+base+"/designer/diff", s.app.Scoped(core.ConnectorRead, s.designerDiff))
	mux.HandleFunc("POST "+base+"/designer/simulate", s.app.Scoped(core.ConnectorRead, s.designerSimulate))
	mux.HandleFunc("POST "+base+"/designer/starter", s.app.Scoped(core.ConnectorWrite, s.designerStarter))
}

func (s *service) designerRules(w http.ResponseWriter, _ *http.Request, _ *core.Actor) {
	core.JSON(w, http.StatusOK, custom.Catalogue())
}

func (s *service) designerValidate(w http.ResponseWriter, r *http.Request, _ *core.Actor) {
	var in struct {
		Provider string          `json:"provider"`
		Template json.RawMessage `json:"template"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	design, err := custom.Load(in.Provider, in.Template)
	if err != nil {
		core.JSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	digest, _ := design.Digest()
	core.JSON(w, http.StatusOK, map[string]any{"valid": true, "sha256": digest})
}

func (s *service) designerExport(w http.ResponseWriter, r *http.Request, _ *core.Actor) {
	var in struct {
		Provider string          `json:"provider"`
		Template json.RawMessage `json:"template"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	design, err := custom.Load(in.Provider, in.Template)
	if err != nil {
		refuse(w, http.StatusBadRequest, "CONNECTOR_INVALID", map[string]any{"detail": err.Error()})
		return
	}
	packed, err := design.Pack()
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "ENCODING_FAILED")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="template.json"`)
	w.WriteHeader(http.StatusOK)
	w.Write(packed)
}

func (s *service) designerImport(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Document json.RawMessage `json:"document"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	design, verified, err := custom.Unpack(in.Document)
	if err != nil {
		refuse(w, http.StatusBadRequest, "CONNECTOR_INVALID", map[string]any{"detail": err.Error()})
		return
	}
	exported, err := design.Export()
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "ENCODING_FAILED")
		return
	}
	digest, _ := design.Digest()
	core.JSON(w, http.StatusOK, map[string]any{"provider": design.Provider, "template": json.RawMessage(exported), "sha256": digest, "verified": verified})
}

func (s *service) designerDiff(w http.ResponseWriter, r *http.Request, _ *core.Actor) {
	var in struct {
		BeforeProvider string          `json:"before_provider"`
		Before         json.RawMessage `json:"before"`
		AfterProvider  string          `json:"after_provider"`
		After          json.RawMessage `json:"after"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	left, err := custom.Load(in.BeforeProvider, in.Before)
	if err != nil {
		refuse(w, http.StatusBadRequest, "CONNECTOR_INVALID", map[string]any{"detail": "before: " + err.Error()})
		return
	}
	right, err := custom.Load(in.AfterProvider, in.After)
	if err != nil {
		refuse(w, http.StatusBadRequest, "CONNECTOR_INVALID", map[string]any{"detail": "after: " + err.Error()})
		return
	}
	var before, after custom.Exporter
	if left.REST != nil {
		before = left.REST
	} else {
		before = left.Webhook
	}
	if right.REST != nil {
		after = right.REST
	} else {
		after = right.Webhook
	}
	changes, err := custom.Diff(before, after)
	if err != nil {
		refuse(w, http.StatusBadRequest, "CONNECTOR_INVALID", map[string]any{"detail": err.Error()})
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"changes": changes})
}

func (s *service) designerSimulate(w http.ResponseWriter, r *http.Request, _ *core.Actor) {
	var in struct {
		Template  json.RawMessage `json:"template"`
		Operation string          `json:"operation"`
		Sample    custom.Sample   `json:"sample"`
		Mock      custom.Mock     `json:"mock"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	design, err := custom.Load(custom.ProviderREST, in.Template)
	if err != nil || design.REST == nil {
		refuse(w, http.StatusBadRequest, "CONNECTOR_INVALID", map[string]any{"detail": "template must be a valid custom REST template"})
		return
	}
	sim, err := design.REST.Simulate(in.Operation, in.Sample, in.Mock, s.app.Now())
	if err != nil {
		refuse(w, http.StatusBadRequest, "SIMULATION_FAILED", map[string]any{"detail": err.Error()})
		return
	}
	core.JSON(w, http.StatusOK, sim)
}

func (s *service) designerStarter(w http.ResponseWriter, r *http.Request, _ *core.Actor) {
	var in struct {
		Name  string `json:"name"`
		Mode  string `json:"mode"`
		Scope struct {
			Environment string `json:"environment"`
			Host        string `json:"host"`
			Method      string `json:"method"`
			Path        string `json:"path"`
		} `json:"scope"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Name == "" {
		in.Name = "Custom WAF"
	}
	if in.Mode == "" {
		in.Mode = "dry_run"
	}
	starter := custom.Starter(in.Name, in.Mode, in.Scope)
	exported, err := starter.Export()
	if err != nil {
		core.Fail(w, http.StatusInternalServerError, "ENCODING_FAILED")
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"template": json.RawMessage(exported)})
}
