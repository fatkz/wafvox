package policies

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"

	"wafcore/internal/ai"
	"wafcore/internal/control/core"
	"wafcore/internal/control/review"
	"wafcore/internal/policy"
)

const (
	maxWholeBound    = 1 << 53
	maxRuleRevision  = 9999
	noteNotMapped    = "this content class is covered by the security rule set, not by the parameter schema"
	noteNotString    = "content classes apply to string parameters only"
	noteLocation     = "cookies cannot be declared in a route"
	noteEnum         = "an allowed value list is supported for string parameters only"
	noteRounded      = "the bound was moved to a whole number"
	noteDropped      = "the bound is outside the supported range and was left out"
	noteMixedBodies  = "the route has one body format, the field was placed in it"
	assistUnusable   = "ASSIST_UNAVAILABLE"
	assistNoEndpoint = "REQUEST_NOT_SUPPORTED"
)

type Assistant interface {
	DraftAssist(ctx context.Context, actor *core.Actor, req ai.DraftRequest) (review.AssistResult, error)
}

type assistNote struct {
	Kind   string `json:"kind"`
	Target string `json:"target,omitempty"`
	Detail string `json:"detail"`
}

type assistExample struct {
	Name     string   `json:"name"`
	Location string   `json:"location"`
	Accepted []string `json:"accepted"`
	Rejected []string `json:"rejected"`
}

type assistView struct {
	Used        bool            `json:"used"`
	Provider    string          `json:"provider"`
	Model       string          `json:"model,omitempty"`
	Reason      string          `json:"reason,omitempty"`
	Cost        string          `json:"cost"`
	Route       *policy.Route   `json:"route"`
	RouteDetail string          `json:"route_detail,omitempty"`
	Notes       []assistNote    `json:"notes"`
	Examples    []assistExample `json:"examples"`
}

type modelParams struct {
	query    []policy.Param
	path     []policy.Param
	headers  []policy.Param
	body     []policy.Param
	bodyKind string
	required bool
	notes    []assistNote
	examples []assistExample
}

func singleLine(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
}

func (m *modelParams) note(kind, target, detail string) {
	m.notes = append(m.notes, assistNote{Kind: kind, Target: target, Detail: detail})
}

func (m *modelParams) bound(name string, value *float64, up bool) *int64 {
	if value == nil {
		return nil
	}
	if math.Abs(*value) > maxWholeBound {
		m.note("bound_dropped", name, noteDropped)
		return nil
	}
	whole := math.Floor(*value)
	if up {
		whole = math.Ceil(*value)
	}
	if whole != *value {
		m.note("bound_rounded", name, noteRounded)
	}
	out := int64(whole)
	return &out
}

func copied(value *int) *int {
	if value == nil {
		return nil
	}
	out := *value
	return &out
}

func fromModel(draft ai.PolicyDraft) modelParams {
	out := modelParams{notes: []assistNote{}, examples: []assistExample{}}
	for _, text := range draft.Ambiguities {
		out.note("ambiguity", "", singleLine(text))
	}
	for _, item := range draft.Parameters {
		if item.Location == ai.LocationCookie {
			out.note("location_not_supported", item.Name, noteLocation)
			continue
		}
		param := policy.Param{Name: item.Name, Type: string(item.Type), Required: item.Required, Multi: item.Multi}
		switch item.Type {
		case ai.TypeString:
			param.MinLength, param.MaxLength = copied(item.MinLength), copied(item.MaxLength)
			param.Enum = slices.Clone(item.Enum)
		case ai.TypeInteger:
			param.Minimum, param.Maximum = out.bound(item.Name, item.MinNumber, true), out.bound(item.Name, item.MaxNumber, false)
		case ai.TypeNumber:
			param.Minimum, param.Maximum = out.bound(item.Name, item.MinNumber, false), out.bound(item.Name, item.MaxNumber, true)
		}
		if item.Type != ai.TypeString && len(item.Enum) > 0 {
			out.note("enum_not_mapped", item.Name, noteEnum)
		}
		for _, class := range item.ForbiddenContent {
			deny := ""
			switch class {
			case ai.ContentXSS, ai.ContentMarkup:
				deny = "html_tag"
			case ai.ContentControlChars:
				deny = "control"
			}
			switch {
			case item.Type != ai.TypeString:
				out.note("content_class_not_mapped", item.Name, noteNotString)
			case deny == "":
				out.note("content_class_not_mapped", item.Name, string(class)+": "+noteNotMapped)
			case !slices.Contains(param.Deny, deny):
				param.Deny = append(param.Deny, deny)
			}
		}
		switch item.Location {
		case ai.LocationQuery:
			out.query = append(out.query, param)
		case ai.LocationPath:
			out.path = append(out.path, param)
		case ai.LocationHeader:
			out.headers = append(out.headers, param)
		default:
			kind := "json"
			if item.Location == ai.LocationForm {
				kind = "form"
			}
			if out.bodyKind == "" {
				out.bodyKind = kind
			}
			if kind != out.bodyKind {
				out.note("mixed_body_kinds", item.Name, noteMixedBodies)
			}
			out.body = append(out.body, param)
			out.required = out.required || item.Required
		}
		if len(item.PositiveExamples)+len(item.NegativeExamples) > 0 {
			out.examples = append(out.examples, assistExample{Name: item.Name, Location: string(item.Location), Accepted: append([]string{}, item.PositiveExamples...), Rejected: append([]string{}, item.NegativeExamples...)})
		}
	}
	return out
}

func (s *service) modelRoute(ctx context.Context, actor *core.Actor, target location, base policy.Route, text string) *assistView {
	view := &assistView{Provider: review.ProviderLocal, Notes: []assistNote{}, Examples: []assistExample{}}
	if base.Method == "" || base.Path == "" {
		view.Reason = assistNoEndpoint
		return view
	}
	result, err := s.assist.DraftAssist(ctx, actor, ai.DraftRequest{Method: base.Method, Path: base.Path, Description: text})
	if err != nil {
		view.Reason = assistUnusable
		return view
	}
	view.Used, view.Provider, view.Model, view.Reason, view.Cost = result.Used, result.Provider, result.Model, result.Reason, result.Cost
	if !result.Used {
		return view
	}
	converted := fromModel(result.Draft)
	route := policy.Route{ID: base.ID, Method: base.Method, Path: base.Path, Mode: base.Mode, Description: base.Description,
		PathParams: converted.path, Query: converted.query, AdditionalQuery: "reject", Headers: converted.headers, Response: base.Response}
	if route.Query == nil {
		route.Query = []policy.Param{}
	}
	if len(converted.body) > 0 {
		route.Body = &policy.Body{Kind: converted.bodyKind, MaxBytes: draftBodySize, Required: converted.required, Additional: "reject", Fields: converted.body}
	}
	view.Route, view.RouteDetail = s.compilable(actor.OrgID, target, route)
	view.Notes, view.Examples = converted.notes, converted.examples
	return view
}

func raiseMaxLength(d *draft, change review.Proposal) error {
	if change.Operation != review.OperationRaiseMaxLength {
		return review.ErrProposalNotApplicable
	}
	for index := range d.Routes {
		route := &d.Routes[index]
		if route.ID != change.RouteID {
			continue
		}
		var params []policy.Param
		switch {
		case change.Location == "query":
			params = route.Query
		case change.Location == "path":
			params = route.PathParams
		case change.Location == "body" && route.Body != nil:
			params = route.Body.Fields
		}
		for at := range params {
			param := &params[at]
			if param.Name != change.Field {
				continue
			}
			if param.MaxLength == nil || *param.MaxLength >= change.MaxLength || param.Revision >= maxRuleRevision {
				return review.ErrProposalNotApplicable
			}
			longest := change.MaxLength
			param.MaxLength = &longest
			param.Revision = max(param.Revision, 1) + 1
			return nil
		}
	}
	return review.ErrProposalNotApplicable
}

type DraftEditor struct {
	s *service
}

func NewDraftEditor(app *core.App) *DraftEditor {
	return &DraftEditor{s: &service{app: app, cache: newSnapshots()}}
}

func (e *DraftEditor) Apply(ctx context.Context, actor *core.Actor, change review.Proposal) (int64, error) {
	if !core.UUID.MatchString(change.SiteID) {
		return 0, review.ErrProposalNotApplicable
	}
	extra := map[string]any{"location": change.Location, "field": change.Field, "max_length": change.MaxLength, "observed_reason": change.ObservedReason}
	out, err := e.s.change(ctx, actor, change.SiteID, nil, "ai_recommendation", change.RouteID, extra, func(d *draft) error {
		return raiseMaxLength(d, change)
	})
	var known *problem
	if errors.As(err, &known) {
		return 0, fmt.Errorf("%w: %s", review.ErrProposalNotApplicable, known.code)
	}
	return out.Revision, err
}

var _ review.DraftEditor = (*DraftEditor)(nil)
