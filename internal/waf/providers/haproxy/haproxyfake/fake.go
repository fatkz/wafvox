package haproxyfake

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const lineLimit = 16384

type entry struct {
	ref     uint64
	pattern string
	runtime bool
}

type acl struct {
	name    string
	line    int
	entries []entry
}

type Server struct {
	mu        sync.Mutex
	now       func() time.Time
	acls      []*acl
	level     string
	pointer   uint64
	listeners []net.Listener
	conns     map[net.Conn]struct{}
	lines     []string
	writes    int
	clears    int
	armed     int
	dropping  int
	shiftIn   int
	closed    bool
}

func New(now func() time.Time) *Server {
	return &Server{now: now, level: "admin", pointer: 0x55d0c0a81000, conns: map[net.Conn]struct{}{}}
}

func (s *Server) Listen(network, address string) (string, error) {
	if network != "unix" && network != "tcp" {
		return "", errors.New("only unix or tcp can be listened on")
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.listeners = append(s.listeners, listener)
	s.closed = false
	s.mu.Unlock()
	go s.accept(listener)
	return network + ":" + listener.Addr().String(), nil
}

func (s *Server) Close() {
	s.mu.Lock()
	listeners, conns := s.listeners, s.conns
	s.listeners, s.conns, s.closed = nil, map[net.Conn]struct{}{}, true
	s.mu.Unlock()
	for _, listener := range listeners {
		listener.Close()
	}
	for conn := range conns {
		conn.Close()
	}
}

func (s *Server) Define(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acls = append(s.acls, &acl{name: name, line: 40 + len(s.acls)})
	return len(s.acls) - 1
}

func (s *Server) find(name string) *acl {
	for _, item := range s.acls {
		if item.name == name && name != "" {
			return item
		}
	}
	return nil
}

func (s *Server) Seed(name, pattern string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if item := s.find(name); item != nil {
		s.pointer += 0xf0
		item.entries = append(item.entries, entry{ref: s.pointer, pattern: pattern})
	}
}

func (s *Server) Inject(name, pattern string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if item := s.find(name); item != nil {
		s.pointer += 0xf0
		item.entries = append(item.entries, entry{ref: s.pointer, pattern: pattern, runtime: true})
	}
}

func (s *Server) SetLevel(level string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.level = level
}

func (s *Server) Restart() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range s.acls {
		kept := item.entries[:0]
		for _, e := range item.entries {
			if !e.runtime {
				kept = append(kept, e)
			}
		}
		item.entries = kept
	}
}

func (s *Server) shift() {
	s.acls = append([]*acl{{name: "", line: 12}}, s.acls...)
}

func (s *Server) Renumber() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shift()
}

func (s *Server) RenumberAfter(connections int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shiftIn = connections
}

func (s *Server) DropWrite(connections int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armed = connections
}

func (s *Server) Entries(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	if item := s.find(name); item != nil {
		for _, e := range item.entries {
			out = append(out, e.pattern)
		}
	}
	return out
}

func (s *Server) Unnamed(id int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	if id >= 0 && id < len(s.acls) {
		for _, e := range s.acls[id].entries {
			out = append(out, e.pattern)
		}
	}
	return out
}

func (s *Server) Lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

func (s *Server) ResetLines() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = nil
}

func (s *Server) Writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

func (s *Server) Clears() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clears
}

func (s *Server) accept(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			conn.Close()
			continue
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.session(conn)
	}
}

func (s *Server) session(conn net.Conn) {
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	reader := bufio.NewReaderSize(conn, lineLimit)
	raw, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	reply, send := s.process(strings.TrimSuffix(string(raw), "\n"))
	if send {
		conn.Write([]byte(reply))
	}
}

func split(line string) ([]string, bool) {
	var commands []string
	var current strings.Builder
	for i := range len(line) {
		switch line[i] {
		case '\\':
			return nil, false
		case ';':
			commands = append(commands, current.String())
			current.Reset()
		default:
			current.WriteByte(line[i])
		}
	}
	return append(commands, current.String()), true
}

func (s *Server) process(line string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shiftIn > 0 {
		if s.shiftIn--; s.shiftIn == 0 {
			s.shift()
		}
	}
	s.lines = append(s.lines, line)
	if s.armed > 0 && (strings.Contains(line, "add acl ") || strings.Contains(line, "del acl ")) {
		s.dropping, s.armed = s.armed, 0
	}
	drop := false
	if s.dropping > 0 {
		s.dropping--
		drop = true
	}
	commands, ok := split(line)
	if !ok || strings.ContainsAny(line, "\r\x00") || strings.Contains(line, "<<") {
		return "Unknown command: escape sequences and payloads are not served here, type 'help' for a list of commands\n\n", !drop
	}
	var out strings.Builder
	for _, command := range commands {
		out.WriteString(s.run(command))
		out.WriteString("\n")
	}
	return out.String(), !drop
}

func (s *Server) lookup(ref string) *acl {
	if id, ok := strings.CutPrefix(ref, "#"); ok {
		number, err := strconv.Atoi(id)
		if err != nil || number < 0 || number >= len(s.acls) || strconv.Itoa(number) != id {
			return nil
		}
		return s.acls[number]
	}
	return s.find(ref)
}

func validPattern(pattern string) bool {
	if _, err := netip.ParseAddr(pattern); err == nil {
		return !strings.Contains(pattern, "%")
	}
	_, err := netip.ParsePrefix(pattern)
	return err == nil
}

func (s *Server) privileged() bool {
	return s.level == "admin" || s.level == "operator"
}

func (s *Server) run(command string) string {
	if command != strings.TrimSpace(command) || strings.Contains(command, "  ") || strings.Contains(command, "\t") {
		return "Unknown command: '" + command + "', type 'help' for a list of commands\n"
	}
	args := strings.Split(command, " ")
	switch {
	case command == "show cli level":
		return s.level + "\n"
	case command == "show acl":
		var out strings.Builder
		out.WriteString("# id (file) description\n")
		for id, item := range s.acls {
			if item.name == "" {
				fmt.Fprintf(&out, "%d () acl 'src' file '/etc/haproxy/haproxy.cfg' line %d. curr_ver=0 next_ver=0 entry_cnt=%d\n", id, item.line, len(item.entries))
				continue
			}
			fmt.Fprintf(&out, "%d (%s) pattern loaded from file '%s' used by acl at file '/etc/haproxy/haproxy.cfg' line %d. curr_ver=0 next_ver=0 entry_cnt=%d\n", id, item.name, item.name, item.line, len(item.entries))
		}
		return out.String()
	case len(args) >= 2 && args[0] == "show" && args[1] == "acl":
		if len(args) != 3 {
			return "Unknown ACL identifier. Please use #<id> or <file>.\n"
		}
		item := s.lookup(args[2])
		if item == nil {
			return "Unknown ACL identifier. Please use #<id> or <file>.\n"
		}
		var out strings.Builder
		for _, e := range item.entries {
			fmt.Fprintf(&out, "0x%x %s\n", e.ref, e.pattern)
		}
		return out.String()
	case len(args) >= 2 && args[0] == "add" && args[1] == "acl":
		if !s.privileged() {
			return "Permission denied\n"
		}
		if len(args) != 4 {
			return "'add acl' expects two parameters: ACL identifier and pattern.\n"
		}
		item := s.lookup(args[2])
		if item == nil {
			return "Unknown ACL identifier. Please use #<id> or <file>.\n"
		}
		if !validPattern(args[3]) {
			return "'" + args[3] + "' is not a valid IPv4 or IPv6 address.\n"
		}
		s.pointer += 0xf0
		item.entries = append(item.entries, entry{ref: s.pointer, pattern: args[3], runtime: true})
		s.writes++
		return ""
	case len(args) >= 2 && args[0] == "del" && args[1] == "acl":
		if !s.privileged() {
			return "Permission denied\n"
		}
		if len(args) != 4 {
			return "This command expects two parameters: ACL identifier and key.\n"
		}
		item := s.lookup(args[2])
		if item == nil {
			return "Unknown ACL identifier. Please use #<id> or <file>.\n"
		}
		kept, removed := item.entries[:0:0], 0
		for _, e := range item.entries {
			if e.pattern == args[3] || "#"+fmt.Sprintf("0x%x", e.ref) == args[3] {
				removed++
				continue
			}
			kept = append(kept, e)
		}
		if removed == 0 {
			return "Key not found.\n"
		}
		item.entries = kept
		s.writes++
		return ""
	case len(args) >= 2 && args[0] == "clear" && args[1] == "acl":
		if !s.privileged() {
			return "Permission denied\n"
		}
		if len(args) != 3 {
			return "Unknown ACL identifier. Please use #<id> or <file>.\n"
		}
		item := s.lookup(args[2])
		if item == nil {
			return "Unknown ACL identifier. Please use #<id> or <file>.\n"
		}
		item.entries = nil
		s.clears++
		s.writes++
		return ""
	}
	return "Unknown command: '" + command + "', type 'help' for a list of commands\n"
}
