package engine

func (s *Snapshot) Learning() bool {
	return s.learning
}

func (s *Snapshot) learn(d Decision, req *Request, unknown *finding) Decision {
	d.Mode = ModeObserve
	pairs, ok := parseQuery(req.RawQuery)
	if !ok {
		return conclude(d, structural("QUERY_MALFORMED", "request-syntax-v1", "query", 400))
	}
	if found, hit := s.scanner.scan(req, pairs, nil); hit {
		return conclude(d, &found)
	}
	return conclude(d, unknown)
}
