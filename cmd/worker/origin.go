package main

import (
	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
	"wafcore/internal/waf/registry"
)

func (r *runtime) origin(cfg waf.Config) string {
	switch {
	case r.endpoints[cfg.ID] != "" || r.endpoints[cfg.Provider] != "":
		return registry.EndpointOverride
	case cfg.Provider == custom.ProviderREST || cfg.Provider == custom.ProviderWebhook:
		return registry.EndpointCustom
	}
	return registry.EndpointProvider
}
