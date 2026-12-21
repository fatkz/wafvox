package cloudflarefake

import (
	"net/http"
	"strconv"
	"time"
)

const AccountName = "Local test account"

type named struct {
	id   string
	name string
	kind string
}

func (s *Server) AddList(id, name, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists = append(s.lists, named{id: id, name: name, kind: kind})
}

func (s *Server) AddZone(id, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.zones = append(s.zones, named{id: id, name: name})
}

func (s *Server) window(w http.ResponseWriter, r *http.Request, area string, extra string, total int) (int, int, bool) {
	if r.Method != http.MethodGet {
		s.refuse(w, http.StatusMethodNotAllowed, 7001, "Method not allowed")
		return 0, 0, false
	}
	if s.denied[area] {
		s.refuse(w, http.StatusForbidden, 10000, "Authentication error")
		return 0, 0, false
	}
	query := r.URL.Query()
	page, size := 1, 20
	for key, values := range query {
		if len(values) != 1 || (key != "page" && key != "per_page" && key != extra) {
			s.refuse(w, http.StatusBadRequest, 10005, "invalid query")
			return 0, 0, false
		}
	}
	if query.Has("page") {
		n, err := strconv.Atoi(query.Get("page"))
		if err != nil || n < 1 {
			s.refuse(w, http.StatusBadRequest, 10005, "invalid page")
			return 0, 0, false
		}
		page = n
	}
	if query.Has("per_page") {
		n, err := strconv.Atoi(query.Get("per_page"))
		if err != nil || n < 5 || n > 50 {
			s.refuse(w, http.StatusBadRequest, 10005, "invalid per_page")
			return 0, 0, false
		}
		size = n
	}
	begin := min((page-1)*size, total)
	return begin, min(begin+size, total), true
}

func (s *Server) accounts(w http.ResponseWriter, r *http.Request) {
	begin, end, ok := s.window(w, r, "accounts", "", 1)
	if !ok {
		return
	}
	result := []any{}
	if begin < end {
		result = append(result, map[string]any{"id": AccountID, "name": AccountName, "type": "standard"})
	}
	s.reply(w, http.StatusOK, result, map[string]any{"count": len(result), "total_count": 1})
}

func (s *Server) zoneList(w http.ResponseWriter, r *http.Request) {
	all := append([]named{{id: ZoneID, name: Host}}, s.zones...)
	begin, end, ok := s.window(w, r, "zones", "account.id", len(all))
	if !ok {
		return
	}
	if account := r.URL.Query().Get("account.id"); account != "" && account != AccountID {
		begin, end = 0, 0
	}
	result := []any{}
	for _, zone := range all[begin:end] {
		result = append(result, map[string]any{"id": zone.id, "name": zone.name, "status": "active", "account": map[string]any{"id": AccountID, "name": AccountName}})
	}
	s.reply(w, http.StatusOK, result, map[string]any{"count": len(result), "total_count": len(all)})
}

func (s *Server) listIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.refuse(w, http.StatusMethodNotAllowed, 7001, "Method not allowed")
		return
	}
	if s.denied["lists"] {
		s.refuse(w, http.StatusForbidden, 10000, "Authentication error")
		return
	}
	if r.URL.RawQuery != "" {
		s.refuse(w, http.StatusBadRequest, 10005, "invalid query")
		return
	}
	references := s.external
	for _, rule := range s.rules {
		if listUse.MatchString(rule.Expression) {
			references++
		}
	}
	stamp := s.now().UTC().Format(time.RFC3339)
	result := []any{map[string]any{
		"id": ListID, "name": ListName, "description": "wafvox", "kind": s.kind, "num_items": len(s.entries), "num_referencing_filters": references,
		"created_on": "2026-01-01T08:00:00Z", "modified_on": stamp,
	}}
	for _, list := range s.lists {
		result = append(result, map[string]any{
			"id": list.id, "name": list.name, "description": "", "kind": list.kind, "num_items": 0, "num_referencing_filters": 0,
			"created_on": "2026-01-01T08:00:00Z", "modified_on": stamp,
		})
	}
	s.reply(w, http.StatusOK, result, nil)
}
