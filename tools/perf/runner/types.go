package runner

import (
	"net/http"
	"net/netip"

	"wafcore/cmd/loadgen/gen"
)

var DemoNames = []string{"shop", "agent", "agent2", "nginx", "apache", "adapter"}

type Resolver func(host string) ([]netip.Addr, error)

type Guard struct {
	Names   []string
	Resolve Resolver
}

type ExternalState struct {
	ReviewSampling map[string]*bool
	LiveWrites     map[string]*bool
}

type Stack struct {
	Target    gen.Target
	Admin     *http.Client
	AdminURLs []string
	Hooks     *http.Client
	HooksURL  string
}
