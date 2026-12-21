package policies

import (
	"cmp"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"wafcore/internal/control/core"
	"wafcore/internal/nldraft"
	"wafcore/internal/policy"
)

const (
	maxHandParams  = 128
	maxGroupRoutes = 16
	sourceText     = "text"
	sourceHand     = "hand"
)

var (
	paramPlaces = []string{"path", "query", "header", "body"}
	versionTail = regexp.MustCompile(`^(.+)-v([0-9]+)$`)
)

type handParam struct {
	In    string        `json:"in"`
	Param *policy.Param `json:"param"`
}

type paramRef struct {
	In   string `json:"in"`
	Name string `json:"name"`
}

type groupParam struct {
	In     string       `json:"in"`
	Source string       `json:"source"`
	Param  policy.Param `json:"param"`
}

type groupRoute struct {
	Method   string        `json:"method"`
	ID       string        `json:"id"`
	Route    *policy.Route `json:"route"`
	Detail   string        `json:"detail,omitempty"`
	Replaces bool          `json:"replaces"`
}

func sameName(place, left, right string) bool {
	if place == "header" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func (in assistInput) text() string {
	if in.Text == nil {
		return ""
	}
	return *in.Text
}

func (in assistInput) problem() string {
	text := in.text()
	if in.Methods == nil && text == "" || len(text) > nldraft.MaxInput || !utf8.ValidString(text) {
		return "TEXT_INVALID"
	}
	if in.Methods != nil && (len(in.Methods) == 0 || len(in.Methods) > len(policy.Methods)) {
		return "METHODS_INVALID"
	}
	for index, method := range in.Methods {
		if !slices.Contains(policy.Methods, method) || slices.Contains(in.Methods[:index], method) {
			return "METHODS_INVALID"
		}
	}
	if len(in.Params) > maxHandParams || len(in.Remove) > maxHandParams {
		return "PARAMS_INVALID"
	}
	for index, item := range in.Params {
		if !slices.Contains(paramPlaces, item.In) || item.Param == nil {
			return "PARAMS_INVALID"
		}
		for _, earlier := range in.Params[:index] {
			if earlier.In == item.In && sameName(item.In, earlier.Param.Name, item.Param.Name) {
				return "PARAMS_INVALID"
			}
		}
	}
	for _, item := range in.Remove {
		if !slices.Contains(paramPlaces, item.In) || item.Name == "" || len(item.Name) > 128 {
			return "PARAMS_INVALID"
		}
	}
	return ""
}

func merged(text nldraft.Draft, hand []handParam, remove []paramRef) []groupParam {
	out := []groupParam{}
	stated := func(place string, params []policy.Param) {
		for _, param := range params {
			dropped := slices.ContainsFunc(remove, func(ref paramRef) bool {
				return ref.In == place && sameName(place, ref.Name, param.Name)
			})
			if !dropped {
				out = append(out, groupParam{In: place, Source: sourceText, Param: param})
			}
		}
	}
	stated("path", text.PathParams)
	stated("query", text.Query)
	stated("body", text.Body)
	for _, item := range hand {
		entry := groupParam{In: item.In, Source: sourceHand, Param: *item.Param}
		at := slices.IndexFunc(out, func(known groupParam) bool {
			return known.In == item.In && sameName(item.In, known.Param.Name, item.Param.Name)
		})
		if at >= 0 {
			out[at] = entry
			continue
		}
		out = append(out, entry)
	}
	slices.SortStableFunc(out, func(left, right groupParam) int {
		return cmp.Compare(slices.Index(paramPlaces, left.In), slices.Index(paramPlaces, right.In))
	})
	return out
}

func placed(params []groupParam, place string) []policy.Param {
	var out []policy.Param
	for _, item := range params {
		if item.In == place {
			out = append(out, item.Param)
		}
	}
	return out
}

func groupID(base, method string, several bool) string {
	if !several {
		return base
	}
	lower := strings.ToLower(method)
	if parts := versionTail.FindStringSubmatch(base); parts != nil {
		return parts[1] + "-" + lower + "-v" + parts[2]
	}
	return base + "-" + lower
}

func (s *service) group(org string, target location, base policy.Route, methods []string) []groupRoute {
	out := make([]groupRoute, 0, len(methods))
	for _, method := range methods {
		route := base
		route.Method, route.ID = method, groupID(base.ID, method, len(methods) > 1)
		item := groupRoute{Method: method, ID: route.ID}
		item.Route, item.Detail = s.compilable(org, target, route)
		out = append(out, item)
	}
	return out
}

func (s *suggestion) against(existing []policy.Route) {
	if len(s.Routes) == 0 {
		return
	}
	for index := range s.Routes {
		item := &s.Routes[index]
		for _, saved := range existing {
			if saved.ID == item.ID {
				item.Replaces = true
				continue
			}
			if item.Route != nil && saved.Method == item.Method && saved.Path == item.Route.Path {
				item.Route, item.Detail = nil, fmt.Sprintf("the draft already has a route for %s %s: %s", saved.Method, saved.Path, saved.ID)
			}
		}
	}
	s.Route, s.RouteDetail = s.Routes[0].Route, s.Routes[0].Detail
}

func normalised(route policy.Route) policy.Route {
	if route.Query == nil {
		route.Query = []policy.Param{}
	}
	if route.Body != nil && route.Body.Fields == nil {
		body := *route.Body
		body.Fields = []policy.Param{}
		route.Body = &body
	}
	return route
}

func (s *service) putRoutes(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	siteID, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Revision *int64         `json:"revision"`
		Routes   []policy.Route `json:"routes"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Revision == nil || *in.Revision < 0 {
		core.Fail(w, http.StatusBadRequest, "REVISION_INVALID")
		return
	}
	if len(in.Routes) == 0 || len(in.Routes) > maxGroupRoutes {
		core.Fail(w, http.StatusBadRequest, "ROUTES_INVALID")
		return
	}
	ids := make([]string, 0, len(in.Routes))
	for index := range in.Routes {
		in.Routes[index] = normalised(in.Routes[index])
		if slices.Contains(ids, in.Routes[index].ID) {
			core.Fail(w, http.StatusBadRequest, "ROUTES_INVALID")
			return
		}
		ids = append(ids, in.Routes[index].ID)
	}
	out, err := s.change(r.Context(), actor, siteID, in.Revision, "upsert_group", "", map[string]any{"route_ids": ids}, func(d *draft) error {
		for _, route := range in.Routes {
			at := slices.IndexFunc(d.Routes, func(saved policy.Route) bool { return saved.ID == route.ID })
			if at >= 0 {
				d.Routes[at] = route
				continue
			}
			if len(d.Routes) >= maxRoutes {
				return reject(http.StatusConflict, "ROUTE_LIMIT")
			}
			d.Routes = append(d.Routes, route)
		}
		return nil
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}
