package openapi

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

type verifier struct {
	mu      sync.Mutex
	layouts map[string]bool
	seen    map[string]bool
	queue   []policy.Route
}

var shared = &verifier{layouts: map[string]bool{}, seen: map[string]bool{}}

func compiles(routes []policy.Route) error {
	if len(routes) == 0 {
		return nil
	}
	bundle, err := starter.Bundle()
	if err != nil {
		return err
	}
	bundle.Routes = routes
	if err := bundle.Validate(); err != nil {
		return err
	}
	snapshot, err := engine.Compile(bundle)
	if err != nil {
		return err
	}
	snapshot.Close()
	return nil
}

func (v *verifier) check(routes []policy.Route) error {
	if len(routes) == 0 {
		return nil
	}
	bundle, err := starter.Bundle()
	if err != nil {
		return err
	}
	bundle.Routes = routes
	if err := bundle.Validate(); err != nil {
		return err
	}
	keys := make([]string, len(routes))
	for index, route := range routes {
		keys[index] = route.Method + " " + route.Path
	}
	sort.Strings(keys)
	layout := strings.Join(keys, "\n")
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.layouts[layout] {
		v.layouts[layout] = true
		if err := compiles(routes); err != nil {
			return err
		}
	}
	for _, route := range routes {
		route.ID = "r"
		encoded, err := json.Marshal(route)
		if err != nil {
			return err
		}
		if !v.seen[string(encoded)] {
			v.seen[string(encoded)] = true
			v.queue = append(v.queue, route)
		}
	}
	return nil
}

func (v *verifier) flush() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	var bins [][]policy.Route
	var taken []map[string]bool
	for number, route := range v.queue {
		route.ID = "r" + strconv.Itoa(number)
		if prefixed := "/" + route.ID + strings.TrimSuffix(route.Path, "/"); len(prefixed) <= 512 {
			route.Path = prefixed
		}
		_, shape, _ := normalizePath(route.Path)
		key := route.Method + " " + shape
		placed := false
		for index := range bins {
			if !taken[index][key] && len(bins[index]) < 500 {
				taken[index][key] = true
				bins[index] = append(bins[index], route)
				placed = true
				break
			}
		}
		if !placed {
			bins = append(bins, []policy.Route{route})
			taken = append(taken, map[string]bool{key: true})
		}
	}
	v.queue = nil
	for _, bin := range bins {
		if compiles(bin) == nil {
			continue
		}
		for _, route := range bin {
			if err := compiles([]policy.Route{route}); err != nil {
				encoded, _ := json.Marshal(route)
				return fmt.Errorf("%w: %s", err, encoded)
			}
		}
		return compiles(bin)
	}
	return nil
}

func TestMain(m *testing.M) {
	code := m.Run()
	if err := shared.flush(); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: one of the generated routes did not compile: %v\n", err)
		code = 1
	}
	os.Exit(code)
}
