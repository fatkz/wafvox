package waf

import (
	"context"
	"sort"
	"strings"
)

const (
	discoveryResources = 200
	discoveryText      = 200
)

type Resource struct {
	Kind       string            `json:"kind"`
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Detail     string            `json:"detail,omitempty"`
	Selectable bool              `json:"selectable"`
	Settings   map[string]string `json:"settings"`
}

type Discovery struct {
	Resources []Resource `json:"resources"`
	Issues    []Limit    `json:"issues"`
	Truncated bool       `json:"truncated"`
}

type Discoverer func(ctx context.Context, settings map[string]string, deps Deps) (Discovery, error)

var discoverers = map[string]Discoverer{}

func RegisterDiscovery(provider string, discoverer Discoverer) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := discoverers[provider]; exists {
		panic("discovery registered twice: " + provider)
	}
	discoverers[provider] = discoverer
}

func Discoverable() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(discoverers))
	for name := range discoverers {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func printable(text string) string {
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, text)
	text = strings.TrimSpace(text)
	if len(text) > discoveryText {
		cut := discoveryText
		for cut > 0 && text[cut]&0xc0 == 0x80 {
			cut--
		}
		text = text[:cut]
	}
	return text
}

func Discover(ctx context.Context, provider string, settings map[string]string, deps Deps) (Discovery, error) {
	registryMu.RLock()
	discoverer := discoverers[provider]
	registryMu.RUnlock()
	if discoverer == nil {
		return Discovery{}, Fail(Unsupported, "DISCOVERY_NOT_SUPPORTED")
	}
	if deps.HTTP == nil || deps.Secrets == nil || deps.Now == nil {
		return Discovery{}, Fail(Rejected, "DISCOVERY_UNAVAILABLE")
	}
	if len(settings) > 32 {
		return Discovery{}, Fail(Rejected, "SETTINGS_INVALID")
	}
	for key, value := range settings {
		if !settingKey.MatchString(key) || len(value) == 0 || len(value) > 512 || strings.ContainsAny(value, "\r\n\x00") {
			return Discovery{}, Fail(Rejected, "SETTINGS_INVALID")
		}
		if strings.HasSuffix(key, "_ref") && !SecretRef(value) {
			return Discovery{}, Fail(Rejected, "SETTINGS_INVALID")
		}
	}
	found, err := discoverer(ctx, settings, deps)
	if err != nil {
		return Discovery{}, err
	}
	out := Discovery{Resources: []Resource{}, Issues: []Limit{}, Truncated: found.Truncated}
	for _, resource := range found.Resources {
		if len(out.Resources) == discoveryResources {
			out.Truncated = true
			break
		}
		clean := Resource{Kind: printable(resource.Kind), ID: printable(resource.ID), Name: printable(resource.Name), Detail: printable(resource.Detail), Selectable: resource.Selectable, Settings: map[string]string{}}
		usable := clean.Kind != "" && clean.ID != ""
		for key, value := range resource.Settings {
			if !settingKey.MatchString(key) || strings.HasSuffix(key, "_ref") || value == "" || len(value) > 512 || printable(value) != value {
				usable = false
				break
			}
			clean.Settings[key] = value
		}
		if !usable {
			continue
		}
		if len(clean.Settings) == 0 {
			clean.Selectable = false
		}
		out.Resources = append(out.Resources, clean)
	}
	for _, issue := range found.Issues {
		if codeShape.MatchString(issue.Code) {
			out.Issues = append(out.Issues, Limit{Code: issue.Code, Detail: printable(issue.Detail)})
		}
	}
	sort.SliceStable(out.Resources, func(i, j int) bool {
		if out.Resources[i].Kind != out.Resources[j].Kind {
			return out.Resources[i].Kind < out.Resources[j].Kind
		}
		if out.Resources[i].Name != out.Resources[j].Name {
			return out.Resources[i].Name < out.Resources[j].Name
		}
		return out.Resources[i].ID < out.Resources[j].ID
	})
	return out, nil
}
