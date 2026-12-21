package engine

func (s *Snapshot) Stream(routeID string) string {
	r := s.byID[routeID]
	if r == nil {
		return ""
	}
	return r.stream
}
