package policy

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
)

const offeredPurposeRunes = 300

func OfferAll(b *Bundle) *Bundle {
	out := *b
	out.Routes = make([]Route, len(b.Routes))
	for index, route := range b.Routes {
		textual := contains(ReviewMethods, route.Method)
		route.PathParams = offer(route, route.PathParams, "path", textual)
		route.Query = offer(route, route.Query, "query", textual)
		if route.Body != nil {
			body := *route.Body
			body.Fields = offer(route, body.Fields, "body", true)
			route.Body = &body
		}
		out.Routes[index] = route
	}
	return &out
}

func offer(route Route, params []Param, location string, allowed bool) []Param {
	if params == nil {
		return nil
	}
	out := slices.Clone(params)
	if !allowed {
		return out
	}
	for index, param := range out {
		if param.Review || !eligible(param) {
			continue
		}
		if strings.TrimSpace(param.Purpose) == "" {
			param.Purpose = derivedPurpose(route, param.Name, location)
		}
		param.Review, param.Automatic = true, true
		out[index] = param
	}
	return out
}

func eligible(p Param) bool {
	return p.Type == "string" && !p.Multi && len(p.Name) <= ReviewNameLength && !aisample.Sensitive(p.Name) && !ai.SensitiveFieldName(p.Name)
}

func derivedPurpose(route Route, name, location string) string {
	description := strings.Join(strings.FieldsFunc(route.Description, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	if description == "" {
		text := []rune(fmt.Sprintf("The %s field %s of %s %s.", location, name, route.Method, route.Path))
		return string(text[:min(len(text), offeredPurposeRunes)])
	}
	suffix := fmt.Sprintf(" Field %s in the %s.", name, location)
	room := offeredPurposeRunes - utf8.RuneCountInString(suffix) - 1
	if runes := []rune(description); len(runes) > room {
		description = strings.TrimSpace(string(runes[:room]))
	}
	if !strings.ContainsAny(description[len(description)-1:], ".!?") {
		description += "."
	}
	return description + suffix
}
