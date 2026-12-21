package engine

import (
	"sort"

	"wafcore/internal/policy"
)

const (
	ReviewHeadBytes  = 32
	reviewParseLimit = 256 << 10
)

type declared struct {
	name     string
	location string
	kind     string
	purpose  string
	review   bool
	auto     bool
}

type Seen struct {
	Name      string
	Location  string
	Type      string
	Purpose   string
	Value     string
	Size      int
	Review    bool
	Repeated  bool
	Automatic bool
}

type SeenFile struct {
	Field    string
	Filename string
	Type     string
	Head     []byte
	Size     int64
}

type Reviewed struct {
	Route    string
	BodyKind string
	Params   []Seen
	Files    []SeenFile
}

func declare(list []declared, params []policy.Param, location string) []declared {
	for _, param := range params {
		list = append(list, declared{name: param.Name, location: location, kind: param.Type, purpose: param.Purpose, review: param.Review, auto: param.Automatic})
	}
	return list
}

func (s *Snapshot) ReviewFields() []string {
	seen := map[string]bool{}
	for _, r := range s.byID {
		for _, item := range r.declared {
			if item.review {
				seen[item.name] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (r *route) note(out *Reviewed, location, name, value string, text bool) {
	for _, item := range r.declared {
		if item.location != location || item.name != name {
			continue
		}
		for index := range out.Params {
			if out.Params[index].Location == location && out.Params[index].Name == name {
				out.Params[index].Repeated = true
				return
			}
		}
		entry := Seen{Name: item.name, Location: location, Type: item.kind, Purpose: item.purpose, Review: item.review && text, Automatic: item.auto}
		if text {
			entry.Size = len(value)
			if entry.Review {
				entry.Value = value
			}
		}
		out.Params = append(out.Params, entry)
		return
	}
}

func head(data []byte) []byte {
	if len(data) > ReviewHeadBytes {
		return data[:ReviewHeadBytes:ReviewHeadBytes]
	}
	return data
}

func (s *Snapshot) Review(req *Request, d Decision) (Reviewed, bool) {
	out, ok := s.review(req, d)
	if len(out.Params) < 2 {
		return out, ok
	}
	r := s.byID[d.RouteID]
	placed := 0
	for _, item := range r.declared {
		for index := placed; index < len(out.Params); index++ {
			if out.Params[index].Location == item.location && out.Params[index].Name == item.name {
				found := out.Params[index]
				copy(out.Params[placed+1:index+1], out.Params[placed:index])
				out.Params[placed] = found
				placed++
				break
			}
		}
	}
	return out, ok
}

func (s *Snapshot) review(req *Request, d Decision) (Reviewed, bool) {
	r := s.byID[d.RouteID]
	if r == nil {
		return Reviewed{}, false
	}
	out := Reviewed{Route: r.path}
	if r.body != nil {
		out.BodyKind = r.body.kind
	}
	if len(r.declared) == 0 && (r.body == nil || len(r.body.files) == 0) {
		return out, true
	}
	out.Params = make([]Seen, 0, len(r.declared))
	if len(r.segments) > 0 {
		if path, ok := cleanPath(req.RawPath); ok && fits(r.segments, path) {
			rest := path[1:]
			for _, part := range r.segments {
				value := rest
				for cut := 0; cut < len(rest); cut++ {
					if rest[cut] == '/' {
						value, rest = rest[:cut], rest[cut+1:]
						break
					}
				}
				if part.name != "" {
					r.note(&out, "path", part.name, value, true)
				}
			}
		}
	}
	if pairs, ok := parseQuery(req.RawQuery); ok {
		for _, pair := range pairs {
			r.note(&out, "query", pair.Name, pair.Value, true)
		}
	}
	if r.body == nil {
		return out, true
	}
	switch r.body.kind {
	case "json":
		if len(req.Body) == 0 || len(req.Body) > r.body.limit {
			break
		}
		if object, ok := parseJSONObject(req.Body); ok {
			for _, name := range r.body.fields {
				value, present := object[name]
				if !present {
					continue
				}
				text, isText := value.(string)
				r.note(&out, "body", name, text, isText)
			}
		}
	case "form":
		if len(req.Body) > r.body.limit {
			break
		}
		if pairs, ok := parseQuery(string(req.Body)); ok {
			for _, pair := range pairs {
				r.note(&out, "body", pair.Name, pair.Value, true)
			}
		}
	case policy.BodyMultipart:
		if d.Upload != nil {
			for _, field := range d.Upload.Fields {
				r.note(&out, "body", field[0], field[1], true)
			}
			for _, file := range d.Upload.Files {
				out.Files = append(out.Files, SeenFile{Field: file.Field, Filename: file.Filename, Type: file.Type, Head: head(file.Data), Size: int64(len(file.Data))})
			}
			break
		}
		if len(req.Body) > reviewParseLimit {
			break
		}
		boundary, refused := r.body.admit(req)
		if refused != nil {
			break
		}
		parts, ok := readParts(req.Body, boundary)
		if !ok {
			break
		}
		for index := range parts {
			item := &parts[index]
			if item.file {
				if _, known := r.body.slots[item.name]; known {
					out.Files = append(out.Files, SeenFile{Field: item.name, Filename: item.filename, Type: item.media, Head: head(item.data), Size: int64(len(item.data))})
				}
				continue
			}
			if len(item.data) <= maxValueBytes {
				r.note(&out, "body", item.name, string(item.data), true)
			}
		}
	}
	return out, true
}
