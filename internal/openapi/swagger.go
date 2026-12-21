package openapi

import (
	"strconv"

	"wafcore/internal/policy"
)

func (im *importer) swaggerBody(method string, entries []entry, operation *object, taken map[string]bool) *policy.Body {
	var payload *entry
	var form []entry
	for index := range entries {
		switch entries[index].in {
		case "body":
			if payload != nil {
				im.note(entries[index].usage, "malformed", "Only one body parameter is allowed; the second one was skipped.")
				continue
			}
			payload = &entries[index]
		case "formData":
			form = append(form, entries[index])
		}
	}
	if payload == nil && len(form) == 0 {
		return nil
	}
	first := form
	if payload != nil {
		first = []entry{*payload}
	}
	if method == "GET" || method == "HEAD" || method == "OPTIONS" {
		im.note(first[0].usage, "body_not_allowed", method+" request cannot carry a body; the body definition was ignored.")
		return nil
	}
	if payload != nil && len(form) > 0 {
		im.note(payload.usage, "malformed", "A body parameter and form parameters cannot be used together; no body policy was generated.")
		return nil
	}
	consumes := im.consumes
	if raw, declared := operation.get("consumes"); declared {
		consumes = im.media(raw, true, nil, first[0].usage)
	}
	if payload != nil {
		return im.payload(*payload, consumes, taken)
	}
	return im.form(form, consumes, taken)
}

func (im *importer) payload(item entry, consumes []string, taken map[string]bool) *policy.Body {
	skipped := []string{}
	for _, name := range consumes {
		if name != jsonMedia {
			skipped = append(skipped, name)
		}
	}
	if len(skipped) > 0 {
		im.note(item.usage, "media_type_not_supported", "No body policy is generated for "+strconv.Itoa(len(skipped))+" content type(s): "+listed(skipped, 5)+".")
	}
	if len(consumes) > 0 && !contains(consumes, jsonMedia) {
		return nil
	}
	value, has := item.param.get("schema")
	if !has {
		im.note(item.usage, "body_schema_not_supported", "Body schema is not defined.")
		return nil
	}
	before := im.refFailed
	im.refFailed = false
	body := im.objectBody("json", item.param, item.pointer, value, item.pointer+"/schema", nil, taken)
	if im.refFailed {
		body = nil
	}
	im.refFailed = before
	return body
}

func (im *importer) form(items []entry, consumes []string, taken map[string]bool) *policy.Body {
	for _, item := range items {
		if item.param.str("type") == "file" {
			im.note(item.usage, "media_type_not_supported", "File parameters need multipart/form-data, for which no body policy is generated.")
			return nil
		}
	}
	if len(consumes) > 0 && !contains(consumes, formMedia) {
		im.note(items[0].usage, "media_type_not_supported", "No body policy is generated for the "+consumes[0]+" content type.")
		return nil
	}
	if !im.spend(len(items)) {
		return nil
	}
	body := &policy.Body{Kind: "form", MaxBytes: policy.MaxInspectedBody, Additional: "reject", Fields: []policy.Param{}}
	for _, item := range items {
		field, ok := im.param(item, "formData")
		switch {
		case !ok:
		case taken[item.name]:
			im.note(item.usage, "duplicate_param", "Form field has the same name as a parameter; it was skipped.")
			ok = false
		case len(body.Fields) >= maxBodyFields:
			im.note(item.usage, "limit_exceeded", "At most 128 fields are taken per body.")
			ok = false
		}
		if !ok {
			body.Additional = "allow"
			continue
		}
		body.Required = body.Required || field.Required
		body.Fields = append(body.Fields, field)
	}
	return body
}
