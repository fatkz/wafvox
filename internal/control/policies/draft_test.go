package policies_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/coretest"
	"wafcore/internal/policy"
)

func TestDraftStartsEmptyAndTracksRevisions(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	first := k.draft()
	if first.Revision != 0 || first.Routes == nil || len(first.Routes) != 0 || first.Paranoia != 1 || first.AnomalyThreshold != 5 || first.UpdatedAt != nil || first.UpdatedBy != nil {
		t.Fatalf("site without a draft should return an empty draft: %+v", first)
	}
	search := searchRoute(t, 100)
	var saved draftView
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/search-v1", map[string]any{"revision": 0, "route": search}), 200, "", "first route").JSON(t, &saved)
	if saved.Revision != 1 || len(saved.Routes) != 1 || saved.Routes[0].ID != "search-v1" || saved.UpdatedBy == nil || *saved.UpdatedBy != k.tenant.UserID || saved.UpdatedAt == nil {
		t.Fatalf("draft after the first write: %+v", saved)
	}
	stale := expect(t, k.owner.Do("PUT", k.base+"/draft/routes/search-v1", map[string]any{"revision": 0, "route": search}), 409, "DRAFT_CHANGED", "write with an old version")
	if current := problemOf(t, stale).Revision; current == nil || *current != 1 {
		t.Fatalf("conflict response should carry the current version number: %s", stale.Body)
	}
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/other-v1", map[string]any{"revision": 1, "route": search}), 400, "ROUTE_ID_MISMATCH", "path and body IDs differ")
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/search-v1", map[string]any{"route": search}), 400, "REVISION_INVALID", "write without version number")
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/search-v1", map[string]any{"revision": 1}), 400, "ROUTE_REQUIRED", "write without routes")
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/search-v1", `{"revision":1,"route":{"id":"search-v1","unknown":1}}`), 400, "JSON_INVALID", "unknown field")
	catalog := starterRoute(t, "catalog-v1")
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/catalog-v1", map[string]any{"revision": 1, "route": catalog}), 200, "", "second route").JSON(t, &saved)
	if saved.Revision != 2 || len(saved.Routes) != 2 || saved.Routes[1].ID != "catalog-v1" {
		t.Fatalf("second route should be appended at the end: %+v", saved)
	}
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/search-v1", map[string]any{"revision": 2, "route": searchRoute(t, 50)}), 200, "", "route update").JSON(t, &saved)
	if saved.Revision != 3 || len(saved.Routes) != 2 || saved.Routes[0].ID != "search-v1" || *saved.Routes[0].Query[1].Maximum != 50 {
		t.Fatalf("updated route should change in place: %+v", saved)
	}
	expect(t, k.owner.Do("DELETE", k.base+"/draft/routes/missing-v1", map[string]any{"revision": 3}), 404, "ROUTE_UNKNOWN", "deleting a missing route")
	gone := expect(t, k.owner.Do("DELETE", k.base+"/draft/routes/catalog-v1", map[string]any{"revision": 2}), 409, "DRAFT_CHANGED", "deletion with an old version")
	if current := problemOf(t, gone).Revision; current == nil || *current != 3 {
		t.Fatalf("deletion conflict should carry the current version number: %s", gone.Body)
	}
	expect(t, k.owner.Do("DELETE", k.base+"/draft/routes/catalog-v1", map[string]any{"revision": 3}), 200, "", "route deletion").JSON(t, &saved)
	if saved.Revision != 4 || len(saved.Routes) != 1 || saved.Routes[0].ID != "search-v1" {
		t.Fatalf("draft after deletion: %+v", saved)
	}
	for _, body := range []map[string]any{
		{"revision": 4, "paranoia": 5, "anomaly_threshold": 5},
		{"revision": 4, "paranoia": 0, "anomaly_threshold": 5},
		{"revision": 4, "paranoia": 2, "anomaly_threshold": 0},
		{"revision": 4, "paranoia": 2, "anomaly_threshold": 101},
		{"revision": 4, "paranoia": 2},
	} {
		expect(t, k.owner.Do("PATCH", k.base+"/draft/security", body), 400, "SECURITY_INVALID", "invalid security setting")
	}
	expect(t, k.owner.Do("PATCH", k.base+"/draft/security", map[string]any{"revision": 3, "paranoia": 2, "anomaly_threshold": 7}), 409, "DRAFT_CHANGED", "security setting with an old version")
	expect(t, k.owner.Do("PATCH", k.base+"/draft/security", map[string]any{"revision": 4, "paranoia": 2, "anomaly_threshold": 7}), 200, "", "security setting").JSON(t, &saved)
	if saved.Revision != 5 || saved.Paranoia != 2 || saved.AnomalyThreshold != 7 || len(saved.Routes) != 1 {
		t.Fatalf("draft after security setting: %+v", saved)
	}
	expect(t, k.owner.Do("DELETE", k.base+"/draft/routes/search-v1", map[string]any{"revision": 5}), 200, "", "deleting the last route").JSON(t, &saved)
	if saved.Revision != 6 || saved.Routes == nil || len(saved.Routes) != 0 {
		t.Fatalf("empty draft should be savable: %+v", saved)
	}
	expect(t, k.owner.Do("PATCH", k.base+"/draft/security", map[string]any{"revision": 6, "paranoia": 1, "anomaly_threshold": 5}), 200, "", "security setting on an empty draft")
	expect(t, k.owner.Do("POST", k.base+"/versions", nil), 409, "DRAFT_EMPTY", "version from an empty draft")
	if stored := k.draft(); stored.Revision != 7 || len(stored.Routes) != 0 || stored.Paranoia != 1 {
		t.Fatalf("draft read back should reflect the last write: %+v", stored)
	}
	rows := actions(h.audit(k.tenant), "policy.draft_update")
	if len(rows) != 7 {
		t.Fatalf("every accepted write should leave an audit row, saw %d: %+v", len(rows), rows)
	}
	wanted := []string{`"change": "upsert"`, `"change": "upsert"`, `"change": "upsert"`, `"change": "delete"`, `"change": "security"`, `"change": "delete"`, `"change": "security"`}
	for index, row := range rows {
		if !strings.Contains(row.Summary, wanted[index]) || row.TargetID != k.site.SiteID || row.ActorID != k.tenant.UserID {
			t.Fatalf("audit row %d does not carry the expected change: %+v", index+1, row)
		}
		if strings.Contains(row.Summary, "max_length") || strings.Contains(row.Summary, "html_tag") || strings.Contains(row.Summary, "exclusions") {
			t.Fatalf("audit row carries the route body: %+v", row)
		}
	}
	if !strings.Contains(rows[1].Summary, `"route_id": "catalog-v1"`) || !strings.Contains(rows[3].Summary, `"route_id": "catalog-v1"`) || strings.Contains(rows[4].Summary, "route_id") {
		t.Fatalf("audit rows do not carry the route ID correctly: %+v", rows)
	}
}

func itemsRoute(id, placeholder string) policy.Route {
	return policy.Route{ID: id, Method: "GET", Path: "/items/{" + placeholder + "}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
		PathParams: []policy.Param{{Name: placeholder, Type: "integer", Required: true, Minimum: new(int64(1))}}}
}

func TestDraftRejectsInvalidRoutesWithoutSaving(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	base := k.put(itemsRoute("items-v1", "id"))
	const marker = "SECRET-REQUEST-DATA"
	with := func(change func(r *policy.Route)) policy.Route {
		route := policy.Route{ID: "trial-v1", Method: "GET", Path: "/trial", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}}
		change(&route)
		return route
	}
	cases := []struct {
		name   string
		route  policy.Route
		detail string
	}{
		{"string length on an integer", with(func(r *policy.Route) {
			r.Query = []policy.Param{{Name: "page", Type: "integer", MaxLength: new(3)}}
		}), "trial-v1: page is not a string and cannot carry string constraints"},
		{"allowed list on a boolean", with(func(r *policy.Route) {
			r.Query = []policy.Param{{Name: "flag", Type: "boolean", Enum: []string{"true", marker}}}
		}), "trial-v1: flag is a boolean and cannot carry an allowed value list"},
		{"reversed number range", with(func(r *policy.Route) {
			r.Query = []policy.Param{{Name: "page", Type: "integer", Minimum: new(int64(10)), Maximum: new(int64(1))}}
		}), "trial-v1: page: number range is reversed"},
		{"reversed length range", with(func(r *policy.Route) {
			r.Query = []policy.Param{{Name: "q", Type: "string", MinLength: new(5), MaxLength: new(2)}}
		}), "trial-v1: q: length range is reversed"},
		{"number range on a string", with(func(r *policy.Route) {
			r.Query = []policy.Param{{Name: "q", Type: "string", Minimum: new(int64(1))}}
		}), "trial-v1: q is not a number and cannot carry a number range"},
		{"unknown type", with(func(r *policy.Route) {
			r.Query = []policy.Param{{Name: "identifier", Type: "uuid-" + marker}}
		}), "trial-v1: identifier: unsupported type"},
		{"path parameter missing from the template", with(func(r *policy.Route) {
			r.Path = "/trial/{id}"
			r.PathParams = []policy.Param{{Name: "sku", Type: "string", Required: true}}
		}), "trial-v1: path template has no parameter sku"},
		{"undefined path parameter", with(func(r *policy.Route) {
			r.Path = "/trial/{id}"
		}), "trial-v1: path parameters do not match the template"},
		{"invalid path template", with(func(r *policy.Route) {
			r.Path = "/trial space " + marker
		}), "trial-v1: invalid path template"},
		{"unknown method", with(func(r *policy.Route) {
			r.Method = "FETCH-" + marker
		}), "trial-v1: unsupported method"},
		{"same method and path", with(func(r *policy.Route) {
			r.Path = "/items/{id}"
			r.PathParams = []policy.Param{{Name: "id", Type: "integer", Required: true}}
		}), "duplicate route: trial-v1"},
		{"template with the same shape", with(func(r *policy.Route) {
			r.Path = "/items/{sku}"
			r.PathParams = []policy.Param{{Name: "sku", Type: "string", Required: true}}
		}), "items-v1 and trial-v1 match the same paths"},
		{"uncompilable rule", with(func(r *policy.Route) {
			r.Rules = []policy.Rule{{ID: "broken", Expr: `query["` + marker + `"] ==`, Kind: "validation", Reason: "BROKEN_RULE"}}
		}), "trial-v1: rule broken: expression could not be compiled"},
		{"non-boolean rule", with(func(r *policy.Route) {
			r.Query = []policy.Param{{Name: "q", Type: "string"}}
			r.Rules = []policy.Rule{{ID: "number", Expr: `size(query["q"])`, Kind: "validation", Reason: "NUMBER_RULE"}}
		}), "trial-v1: rule number: expression does not produce a boolean"},
		{"rule with an invalid regular expression", with(func(r *policy.Route) {
			r.Query = []policy.Param{{Name: "q", Type: "string"}}
			r.Rules = []policy.Rule{{ID: "pattern", Expr: `query["q"].all(v, v.matches("(` + marker + `"))`, Kind: "validation", Reason: "PATTERN_RULE"}}
		}), "trial-v1: rule pattern: expression could not be compiled"},
		{"forbidden header", with(func(r *policy.Route) {
			r.Headers = []policy.Param{{Name: "Authorization", Type: "string"}}
		}), "trial-v1: header name is not allowed"},
	}
	for _, tc := range cases {
		got := expect(t, k.owner.Do("PUT", k.base+"/draft/routes/trial-v1", map[string]any{"revision": base.Revision, "route": tc.route}), 400, "ROUTE_INVALID", tc.name)
		seen := problemOf(t, got)
		if !strings.HasPrefix(seen.Detail, tc.detail) {
			t.Errorf("%s: detail should start with %q, got %q", tc.name, tc.detail, seen.Detail)
		}
		if strings.Contains(string(got.Body), marker) || strings.Contains(seen.Detail, `"`) || len([]rune(seen.Detail)) > 200 || strings.Contains(seen.Detail, "\n") {
			t.Errorf("%s: detail reflects request data or is malformed: %s", tc.name, got.Body)
		}
		if seen.Error != "invalid_request" || seen.RequestID == "" {
			t.Errorf("%s: error body is not in the common format: %s", tc.name, got.Body)
		}
	}
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/Invalid%20Identifier", map[string]any{"revision": base.Revision, "route": with(func(r *policy.Route) { r.ID = "Invalid Identifier" })}), 400, "ROUTE_INVALID", "invalid route ID")
	after := k.draft()
	if after.Revision != base.Revision || len(after.Routes) != 1 || after.Routes[0].ID != "items-v1" {
		t.Fatalf("rejected routes changed the draft: %+v", after)
	}
	if rows := actions(h.audit(k.tenant), "policy.draft_update"); len(rows) != 1 {
		t.Fatalf("rejected writes left an audit row: %+v", rows)
	}
}

func TestDraftHoldsAtMostTwoThousandRoutes(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	ctx := context.Background()
	err := h.app.Tx(ctx, k.tenant.OrgID, k.tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO waf.policy_drafts (site_id, org_id, routes, updated_by, updated_at)
			SELECT $1, $2, jsonb_agg(jsonb_build_object('id', 'r-' || n, 'method', 'GET', 'path', '/r/' || n, 'mode', 'enforce', 'additional_query', 'reject', 'query', '[]'::jsonb)), $3, $4
			FROM generate_series(1, 2000) AS n`, k.site.SiteID, k.tenant.OrgID, k.tenant.UserID, h.app.Now())
		return err
	})
	if err != nil {
		t.Fatalf("could not add full draft: %v", err)
	}
	full := k.draft()
	if full.Revision != 1 || len(full.Routes) != 2000 {
		t.Fatalf("could not read full draft: version %d, %d routes", full.Revision, len(full.Routes))
	}
	expect(t, k.owner.Do("PUT", k.base+"/draft/routes/search-v1", map[string]any{"revision": 1, "route": searchRoute(t, 100)}), 409, "ROUTE_LIMIT", "two thousand and first route")
	if after := k.draft(); after.Revision != 1 || len(after.Routes) != 2000 {
		t.Fatalf("write exceeding the limit changed the draft: version %d, %d routes", after.Revision, len(after.Routes))
	}
}

func TestConcurrentDraftWritersWithSameRevision(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	routes := []policy.Route{searchRoute(t, 100), starterRoute(t, "catalog-v1")}
	clients := []*coretest.Client{k.login(k.tenant.UserID), k.login(k.tenant.UserID)}
	results := make([]coretest.Result, len(routes))
	var wg sync.WaitGroup
	for index := range routes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[index] = clients[index].Do("PUT", k.base+"/draft/routes/"+routes[index].ID, map[string]any{"revision": 0, "route": routes[index]})
		}()
	}
	wg.Wait()
	won, lost := 0, 0
	for index, got := range results {
		switch {
		case got.Status == 200:
			won++
			var saved draftView
			got.JSON(t, &saved)
			if saved.Revision != 1 || len(saved.Routes) != 1 || saved.Routes[0].ID != routes[index].ID {
				t.Fatalf("winning writer should see its own route: %s", got.Body)
			}
		case got.Status == 409 && got.Code() == "DRAFT_CHANGED":
			lost++
			if current := problemOf(t, got).Revision; current == nil || *current != 1 {
				t.Fatalf("losing writer should receive the current version number: %s", got.Body)
			}
		default:
			t.Fatalf("unexpected response: %d %s", got.Status, got.Body)
		}
	}
	if won != 1 || lost != 1 {
		t.Fatalf("exactly one writer should win with the same version number: %d won, %d lost", won, lost)
	}
	if stored := k.draft(); stored.Revision != 1 || len(stored.Routes) != 1 {
		t.Fatalf("draft should reflect the single write: %+v", stored)
	}
}

func accountRoute(t *testing.T) policy.Route {
	t.Helper()
	route := starterRoute(t, "account-v1")
	reply := *route.Response
	reply.MediaTypes = []string{"application/json", "application/problem+json"}
	route.Response = &reply
	return route
}

func TestDraftKeepsUploadAndResponseRoutesUnchanged(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	images := starterRoute(t, "images-v1")
	account := accountRoute(t)
	if images.Body == nil || images.Body.Kind != policy.BodyMultipart || len(images.Body.Files) != 1 || images.Body.Upload == nil || !account.Response.Hold() {
		t.Fatalf("starter routes do not carry the upload and response policies: %+v %+v", images, account)
	}
	k.put(images)
	saved := k.put(account)
	want := []policy.Route{images, account}
	if saved.Revision != 2 || !reflect.DeepEqual(saved.Routes, want) {
		t.Fatalf("saved draft differs from the routes that were sent: %+v", saved)
	}
	if stored := k.draft(); stored.Revision != 2 || !reflect.DeepEqual(stored.Routes, want) {
		t.Fatalf("draft read back differs from the routes that were sent: %+v", stored)
	}
	detail := k.version(k.build().ID)
	var bundle policy.Bundle
	if err := json.Unmarshal(detail.Bundle, &bundle); err != nil {
		t.Fatalf("could not read the built bundle: %v", err)
	}
	if err := bundle.Validate(); err != nil || detail.Routes != 2 || !reflect.DeepEqual(bundle.Routes, want) {
		t.Fatalf("built bundle differs from the draft: %v %+v", err, bundle.Routes)
	}
	plain := starterRoute(t, "images-v1")
	body := *plain.Body
	body.Fields, body.Upload = nil, nil
	plain.ID, plain.Path, plain.Body = "plain-v1", "/plain", &body
	stored := k.put(plain).Routes
	if len(stored) != 3 || stored[2].Body.Fields == nil || len(stored[2].Body.Fields) != 0 || stored[2].Body.Upload != nil || !reflect.DeepEqual(stored[2].Body.Files, images.Body.Files) {
		t.Fatalf("upload route without text fields and options was not kept: %+v", stored)
	}
	verdicts := k.simulate("", map[string]any{"method": "GET", "path": "/account", "query": []map[string]string{}}, map[string]any{"method": "POST", "path": "/images", "query": []map[string]string{}})
	if len(verdicts) != 2 || verdicts[0].Draft == nil || verdicts[0].Draft.Action != "allow" || verdicts[0].Draft.RouteID != "account-v1" || verdicts[1].Draft == nil || verdicts[1].Draft.RouteID != "images-v1" || verdicts[1].Draft.ReasonCode != "BODY_REQUIRED" {
		t.Fatalf("compiled draft does not decide the new routes: %+v", verdicts)
	}
}

func TestDraftRejectsInvalidUploadAndResponseRoutes(t *testing.T) {
	h := setup(t)
	k := h.tenant("test")
	base := k.put(itemsRoute("items-v1", "id"))
	upload := func(change func(r *policy.Route)) policy.Route {
		route := starterRoute(t, "images-v1")
		body := *route.Body
		body.Fields = append([]policy.Param(nil), body.Fields...)
		body.Files = append([]policy.File(nil), body.Files...)
		options := *body.Upload
		body.Upload = &options
		route.Body = &body
		change(&route)
		return route
	}
	reply := func(change func(r *policy.Response)) policy.Route {
		route := accountRoute(t)
		change(route.Response)
		return route
	}
	cases := []struct {
		name   string
		route  policy.Route
		detail string
	}{
		{"files on a JSON body", upload(func(r *policy.Route) { r.Body.Kind, r.Body.MaxBytes = "json", 4096 }), "images-v1: files and upload options need a multipart body"},
		{"upload options on a form body", upload(func(r *policy.Route) { r.Body.Kind, r.Body.MaxBytes, r.Body.Files = "form", 4096, nil }), "images-v1: files and upload options need a multipart body"},
		{"multipart body without files", upload(func(r *policy.Route) { r.Body.Files = nil }), "images-v1: a multipart body needs between 1 and 8 file definitions"},
		{"multipart body with undeclared parts", upload(func(r *policy.Route) { r.Body.Additional = "allow" }), "images-v1: a multipart body cannot accept undeclared parts"},
		{"body limit above the maximum", upload(func(r *policy.Route) { r.Body.MaxBytes = policy.MaxUploadBody + 1 }), "images-v1: body limit must be between 1 and 16777216 bytes"},
		{"file larger than the body", upload(func(r *policy.Route) { r.Body.Files[0].MaxBytes = r.Body.MaxBytes + 1 }), "images-v1: file image needs a byte limit within the body limit"},
		{"file without pixel limits", upload(func(r *policy.Route) { r.Body.Files[0].MaxPixels = 0 }), "images-v1: file image needs pixel, width and height limits"},
		{"file wider than the maximum", upload(func(r *policy.Route) { r.Body.Files[0].MaxWidth = policy.MaxUploadSide + 1 }), "images-v1: file image needs pixel, width and height limits"},
		{"file without accepted types", upload(func(r *policy.Route) { r.Body.Files[0].Types = nil }), "images-v1: file image needs accepted types"},
		{"unsupported file type", upload(func(r *policy.Route) { r.Body.Files[0].Types = []string{"image/svg+xml"} }), "images-v1: file image has an unsupported or duplicate type"},
		{"file field name with a path", upload(func(r *policy.Route) { r.Body.Files[0].Name = "../image" }), "images-v1: invalid file field name"},
		{"file and text field share a name", upload(func(r *policy.Route) { r.Body.Files[0].Name = "title" }), "images-v1: the same name is defined twice: title"},
		{"multi-valued text field", upload(func(r *policy.Route) { r.Body.Fields[0].Multi = true }), "images-v1: a JSON or multipart field cannot be multi-valued: title"},
		{"job lifetime too short", upload(func(r *policy.Route) { r.Body.Upload.JobTTLSeconds = 5 }), "images-v1: invalid upload options"},
		{"negative asynchronous size", upload(func(r *policy.Route) { r.Body.Upload.AsyncOverBytes = -1 }), "images-v1: invalid upload options"},
		{"upload on a GET route", upload(func(r *policy.Route) { r.Method = "GET" }), "images-v1: the method cannot carry a body definition"},
		{"response status out of range", reply(func(r *policy.Response) { r.Statuses = []int{99} }), "account-v1: invalid or duplicate response status: 99"},
		{"duplicate response status", reply(func(r *policy.Response) { r.Statuses = []int{200, 200} }), "account-v1: invalid or duplicate response status: 200"},
		{"response media type outside JSON", reply(func(r *policy.Response) { r.MediaTypes = []string{"text/html"} }), "account-v1: invalid or duplicate response media type"},
		{"response limit above the maximum", reply(func(r *policy.Response) { r.MaxBytes = policy.MaxInspectedResponse + 1 }), "account-v1: response limit must be between 1 and 1048576 bytes"},
		{"unknown policy for unchecked responses", reply(func(r *policy.Response) { r.Unchecked = "drop" }), "account-v1: invalid policy for responses that cannot be inspected"},
		{"response without fields", reply(func(r *policy.Response) { r.Fields = nil }), "account-v1: response field list is empty or too long"},
	}
	for _, tc := range cases {
		got := expect(t, k.owner.Do("PUT", k.base+"/draft/routes/"+tc.route.ID, map[string]any{"revision": base.Revision, "route": tc.route}), 400, "ROUTE_INVALID", tc.name)
		seen := problemOf(t, got)
		if seen.Detail != tc.detail {
			t.Errorf("%s: detail should be %q, got %q", tc.name, tc.detail, seen.Detail)
		}
		if seen.Error != "invalid_request" || seen.RequestID == "" || strings.Contains(seen.Detail, `"`) {
			t.Errorf("%s: error body is not in the common format: %s", tc.name, got.Body)
		}
	}
	after := k.draft()
	if after.Revision != base.Revision || len(after.Routes) != 1 || after.Routes[0].ID != "items-v1" {
		t.Fatalf("rejected routes changed the draft: %+v", after)
	}
	if rows := actions(h.audit(k.tenant), "policy.draft_update"); len(rows) != 1 {
		t.Fatalf("rejected writes left an audit row: %+v", rows)
	}
}
