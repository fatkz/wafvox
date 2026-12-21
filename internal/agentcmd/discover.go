package agentcmd

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"wafcore/internal/waf"
)

const KindDiscover = "connector.discover"

var discoverProvider = regexp.MustCompile(`^[a-z][a-z0-9_]{2,40}$`)

type DiscoverRequest struct {
	Provider string            `json:"provider"`
	Settings map[string]string `json:"settings"`
}

func (e *Executor) discover(ctx context.Context, payload json.RawMessage) (any, error) {
	var in DiscoverRequest
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	if !discoverProvider.MatchString(in.Provider) || len(in.Settings) > 32 {
		return nil, fail("PAYLOAD_INVALID")
	}
	for key, value := range in.Settings {
		if strings.HasSuffix(key, "_ref") && !waf.SecretRef(value) {
			return nil, fail("SECRET_NOT_ALLOWED")
		}
	}
	var out waf.Discovery
	if err := e.call(ctx, KindDiscover, in, &out); err != nil {
		return nil, err
	}
	if out.Resources == nil {
		out.Resources = []waf.Resource{}
	}
	if out.Issues == nil {
		out.Issues = []waf.Limit{}
	}
	return out, nil
}
