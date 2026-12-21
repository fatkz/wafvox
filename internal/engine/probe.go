package engine

func (s *Snapshot) Examine(req *Request) Decision {
	req.counted = true
	return s.inspect(req)
}

func (s *Snapshot) Hosts() []string {
	return append([]string(nil), s.names...)
}
