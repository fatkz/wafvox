package sim

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/crowdsec/crowdsecfake"
	"wafcore/internal/waf/providers/haproxy/haproxyfake"
	"wafcore/internal/waf/providers/nginxplus/nginxplusfake"
)

const (
	nginxZone    = "wafsim_block"
	nginxAgent   = "wafsim-agent"
	haproxyACL   = "/etc/haproxy/wafsim-block.acl"
	haproxyOther = "/etc/haproxy/allow.acl"
	machineID    = "wafsim-worker-01"
)

func (s *Sim) nginx(Binding) (*unit, error) {
	var identityErr error
	s.secret("sim-nginx_plus", func() []byte {
		identity, err := s.pki.Client(nginxAgent)
		identityErr = err
		return identity
	})
	if identityErr != nil {
		return nil, identityErr
	}
	replicas := []*nginxplusfake.Server{
		nginxplusfake.New(s.now, nginxplusfake.WithPrefix("/nginx_plus/r1")),
		nginxplusfake.New(s.now, nginxplusfake.WithPrefix("/nginx_plus/r2")),
	}
	handlers := make([]http.Handler, len(replicas))
	for i, replica := range replicas {
		replica.AddZone(nginxZone, nginxplusfake.Zone{})
		handlers[i] = replica.Handler()
	}
	made := &unit{
		entry: Entry{
			Settings: map[string]string{
				"cluster_id": "wafsim-edge", "api_version": "9", "zone_name": nginxZone, "location_id": "search", "agent_identity_ref": ref("sim-nginx_plus"),
			},
			Endpoint: s.url("/nginx_plus/r1") + "," + s.url("/nginx_plus/r2"), Evidence: waf.EvidenceMembership,
		},
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/nginx_plus/r2/") {
				handlers[1].ServeHTTP(w, r)
				return
			}
			handlers[0].ServeHTTP(w, r)
		}),
		members: func() []Member {
			seen := map[string]Member{}
			for _, replica := range replicas {
				for key, value := range replica.Entries(nginxZone) {
					seen[key] = Member{Address: key, Marker: value, RemoteRef: key}
				}
			}
			out := make([]Member, 0, len(seen))
			for _, member := range seen {
				out = append(out, member)
			}
			return out
		},
		counts: func() (int, int) {
			writes, calls := 0, 0
			for _, replica := range replicas {
				writes += replica.Writes()
				calls += len(replica.Calls())
			}
			return writes, calls
		},
		seed: func(prefix netip.Prefix) error {
			for _, replica := range replicas {
				replica.Seed(nginxZone, canonical(prefix), "1")
			}
			return nil
		},
		fail: func(status int, retry string) error {
			for _, replica := range replicas {
				replica.FailNext(status, retry)
			}
			return nil
		},
		drop: func() error {
			replicas[0].DropResponse(false)
			return nil
		},
		revoke: func() error {
			for _, replica := range replicas {
				replica.Revoke()
			}
			return nil
		},
		restart: func() error {
			for _, replica := range replicas {
				replica.Restart()
			}
			return nil
		},
		load: func(members []Member) {
			for _, member := range members {
				for _, replica := range replicas {
					replica.Seed(nginxZone, member.Address, member.Marker)
				}
			}
		},
	}
	return made, nil
}

func (s *Sim) haproxy(Binding) (*unit, error) {
	s.secret("sim-haproxy-acl", func() []byte { return []byte(haproxyACL + "\n") })
	s.secret("sim-haproxy-socket", func() []byte { return []byte(token(16)) })
	nodes := []*haproxyfake.Server{haproxyfake.New(s.now), haproxyfake.New(s.now)}
	for _, node := range nodes {
		node.Define(haproxyOther)
		node.Define(haproxyACL)
	}
	made := &unit{
		entry: Entry{
			Settings: map[string]string{"node_pool": "wafsim-pool", "socket_ref": ref("sim-haproxy-socket"), "acl_ref": ref("sim-haproxy-acl"), "frontend_id": "fe_main"},
			Evidence: waf.EvidenceMembership,
		},
		members: func() []Member {
			seen := map[string]bool{}
			out := []Member{}
			for _, node := range nodes {
				for _, pattern := range node.Entries(haproxyACL) {
					if !seen[pattern] {
						seen[pattern] = true
						out = append(out, Member{Address: pattern, RemoteRef: pattern})
					}
				}
			}
			return out
		},
		counts: func() (int, int) {
			writes, calls := 0, 0
			for _, node := range nodes {
				writes += node.Writes()
				calls += len(node.Lines())
			}
			return writes, calls
		},
		seed: func(prefix netip.Prefix) error {
			for _, node := range nodes {
				node.Seed(haproxyACL, canonical(prefix))
			}
			return nil
		},
		drop: func() error {
			nodes[0].DropWrite(2)
			return nil
		},
		revoke: func() error {
			for _, node := range nodes {
				node.SetLevel("user")
			}
			return nil
		},
		restore: func() error {
			for _, node := range nodes {
				node.SetLevel("admin")
			}
			return nil
		},
		restart: func() error {
			for _, node := range nodes {
				node.Restart()
			}
			return nil
		},
		listen: func(addresses []string) ([]string, error) {
			if len(addresses) != len(nodes) {
				return nil, errors.New("HAProxy node address count does not match")
			}
			bound := make([]string, len(nodes))
			for i, node := range nodes {
				var endpoint string
				var err error
				for range 50 {
					if endpoint, err = node.Listen("tcp", addresses[i]); err == nil {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
				if err != nil {
					for _, opened := range nodes[:i] {
						opened.Close()
					}
					return nil, err
				}
				bound[i] = strings.TrimPrefix(endpoint, "tcp:")
			}
			return bound, nil
		},
		close: func() {
			for _, node := range nodes {
				node.Close()
			}
		},
	}
	return made, nil
}

func (s *Sim) crowdsec(Binding) (*unit, error) {
	fake := crowdsecfake.New(s.now, crowdsecfake.WithPrefix("/crowdsec"))
	password := s.text("crowdsec-password", 16)
	fake.AddMachine(machineID, password)
	s.secret("sim-crowdsec", func() []byte {
		raw, _ := json.Marshal(map[string]string{"machine_id": machineID, "password": password})
		return raw
	})
	s.secret("sim-crowdsec-lapi", func() []byte { return []byte(s.url("/crowdsec") + "\n") })
	made := &unit{
		entry: Entry{
			Settings: map[string]string{"lapi_ref": ref("sim-crowdsec-lapi"), "bouncer_scope": "ip_wide_acknowledged", "identity_ref": ref("sim-crowdsec")},
			Endpoint: s.url("/crowdsec"), Evidence: waf.EvidenceMembership,
		},
		handler: fake.Handler(),
		members: func() []Member {
			out := []Member{}
			for _, decision := range fake.Active() {
				if decision.Type != "ban" || decision.Simulated {
					continue
				}
				marker := decision.Scenario
				if !strings.HasPrefix(decision.Origin, s.opts.Owner) {
					marker = decision.Origin + " " + decision.Scenario
				}
				out = append(out, Member{Address: decision.Value, Marker: marker, RemoteRef: strconv.FormatInt(decision.ID, 10)})
			}
			return out
		},
		counts: func() (int, int) { return fake.Writes(), len(fake.Calls()) },
		seed: func(prefix netip.Prefix) error {
			scope := "Ip"
			if !prefix.IsSingleIP() {
				scope = "Range"
			}
			fake.Seed("cscli", "manual 'ban' from 'localhost'", scope, canonical(prefix), "ban", 4*time.Hour)
			return nil
		},
		fail: func(status int, retry string) error {
			fake.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			fake.DropResponse(false)
			return nil
		},
		revoke: func() error {
			fake.RevokeMachine(machineID)
			fake.InvalidateTokens()
			return nil
		},
		restore: func() error {
			fake.AddMachine(machineID, password)
			return nil
		},
		restart: func() error {
			fake.InvalidateTokens()
			return nil
		},
	}
	return made, nil
}
