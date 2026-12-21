package awswaffake

import (
	"net/http"
	"strconv"
)

type Listed struct {
	Name        string
	ID          string
	Description string
}

func (s *Server) AddIPSet(name, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sets = append(s.sets, Listed{Name: name, ID: id})
}

func (s *Server) AddWebACL(name, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acls = append(s.acls, Listed{Name: name, ID: id})
}

func (s *Server) listing(w http.ResponseWriter, body []byte, field, kind string, all []Listed) {
	var in struct {
		Scope      *string `json:"Scope"`
		Limit      *int    `json:"Limit"`
		NextMarker *string `json:"NextMarker"`
	}
	if !strict(body, &in) || in.Scope == nil || *in.Scope != s.scope || in.Limit != nil && (*in.Limit < 1 || *in.Limit > 100) {
		s.fault(w, http.StatusBadRequest, "WAFInvalidParameterException")
		return
	}
	size := 100
	if in.Limit != nil {
		size = *in.Limit
	}
	begin := 0
	if in.NextMarker != nil {
		at, err := strconv.Atoi(*in.NextMarker)
		if err != nil || at < 1 || at > len(all) {
			s.fault(w, http.StatusBadRequest, "WAFInvalidParameterException")
			return
		}
		begin = at
	}
	end := min(begin+size, len(all))
	items := make([]any, 0, end-begin)
	for _, item := range all[begin:end] {
		items = append(items, map[string]any{
			"Name": item.Name, "Id": item.ID, "Description": item.Description, "LockToken": "00000000-0000-4000-8000-eeeeeeeeeeee", "ARN": s.arn(kind, item.Name, item.ID),
		})
	}
	out := map[string]any{field: items}
	if end < len(all) {
		out["NextMarker"] = strconv.Itoa(end)
	}
	s.reply(w, out)
}

func (s *Server) listSets(w http.ResponseWriter, body []byte) {
	s.listing(w, body, "IPSets", "ipset", append([]Listed{{Name: IPSetName, ID: IPSetID, Description: s.description}}, s.sets...))
}

func (s *Server) listACLs(w http.ResponseWriter, body []byte) {
	s.listing(w, body, "WebACLs", "webacl", append([]Listed{{Name: WebACLName, ID: WebACLID, Description: "store"}}, s.acls...))
}
