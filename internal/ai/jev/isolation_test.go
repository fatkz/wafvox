package jev

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	adapterPackage   = "wafcore/internal/ai/jev"
	benchmarkCommand = "wafcore/cmd/aieval"
)

var productRoots = []string{"wafcore/internal/control", "wafcore/cmd/control", "wafcore/cmd/agent", "wafcore/internal/sampler"}

type importGraph struct {
	product map[string]map[string]bool
	every   map[string]map[string]bool
}

func moduleRoot(t *testing.T) (string, string) {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory could not be read: %v", err)
	}
	for {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if name, found := strings.CutPrefix(strings.TrimSpace(line), "module "); found {
					return dir, strings.TrimSpace(name)
				}
			}
			t.Fatalf("module name could not be read from go.mod")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod could not be found above the test directory")
		}
		dir = parent
	}
}

func readImports(t *testing.T) importGraph {
	t.Helper()
	root, module := moduleRoot(t)
	graph := importGraph{product: map[string]map[string]bool{}, every: map[string]map[string]bool{}}
	files := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "node_modules" || name == "vendor" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		parsed, err := parser.ParseFile(files, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		owner := module
		if relative != "." {
			owner = module + "/" + filepath.ToSlash(relative)
		}
		for _, spec := range parsed.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if graph.every[owner] == nil {
				graph.every[owner] = map[string]bool{}
			}
			graph.every[owner][imported] = true
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			if graph.product[owner] == nil {
				graph.product[owner] = map[string]bool{}
			}
			graph.product[owner][imported] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("module sources could not be read: %v", err)
	}
	return graph
}

func under(pkg, root string) bool {
	return pkg == root || strings.HasPrefix(pkg, root+"/")
}

func (g importGraph) reaches(from, target string) []string {
	parent := map[string]string{from: ""}
	queue := []string{from}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		edges := g.product[current]
		if current == from {
			edges = g.every[current]
		}
		for next := range edges {
			if _, visited := parent[next]; visited {
				continue
			}
			parent[next] = current
			if next == target {
				path := []string{next}
				for step := current; step != ""; step = parent[step] {
					path = append([]string{step}, path...)
				}
				return path
			}
			queue = append(queue, next)
		}
	}
	return nil
}

func TestAdapterIsImportedOnlyByTheBenchmarkCommand(t *testing.T) {
	graph := readImports(t)
	if !graph.every[benchmarkCommand]["wafcore/internal/ai"] || !graph.every[adapterPackage]["wafcore/internal/ai"] {
		t.Fatalf("the import scan should see the known imports of the benchmark command and of this package")
	}
	if !graph.product[benchmarkCommand][adapterPackage] {
		t.Fatalf("the benchmark command should be the one place that uses the adapter")
	}
	var importers []string
	for pkg, imports := range graph.every {
		if imports[adapterPackage] && pkg != benchmarkCommand && pkg != adapterPackage {
			importers = append(importers, pkg)
		}
	}
	sort.Strings(importers)
	if len(importers) != 0 {
		t.Fatalf("only %s may import %s, also imported by %v", benchmarkCommand, adapterPackage, importers)
	}
	scanned := map[string]int{}
	for pkg := range graph.every {
		for _, root := range productRoots {
			if !under(pkg, root) {
				continue
			}
			scanned[root]++
			if path := graph.reaches(pkg, adapterPackage); path != nil {
				t.Fatalf("product package %s depends on the benchmark adapter through %s", pkg, strings.Join(path, " -> "))
			}
		}
	}
	if scanned["wafcore/internal/control"] == 0 || scanned["wafcore/cmd/control"] == 0 || scanned["wafcore/cmd/agent"] == 0 {
		t.Fatalf("the product packages should have been scanned, got %v", scanned)
	}
}

func TestImportScanDetectsDirectAndIndirectUse(t *testing.T) {
	graph := importGraph{
		product: map[string]map[string]bool{
			"wafcore/internal/control/core": {"wafcore/internal/helper": true},
			"wafcore/internal/helper":       {adapterPackage: true},
			"wafcore/cmd/agent":             {"fmt": true},
		},
		every: map[string]map[string]bool{
			"wafcore/internal/control/core": {"wafcore/internal/helper": true},
			"wafcore/internal/helper":       {adapterPackage: true},
			"wafcore/cmd/agent":             {"fmt": true, "wafcore/internal/onlytests": true},
			"wafcore/internal/onlytests":    {"testing": true},
			"wafcore/internal/sampler":      {adapterPackage: true},
		},
	}
	if path := graph.reaches("wafcore/internal/control/core", adapterPackage); len(path) != 3 || path[1] != "wafcore/internal/helper" {
		t.Fatalf("an indirect dependency should be found with its path, got %v", path)
	}
	if path := graph.reaches("wafcore/internal/sampler", adapterPackage); len(path) != 2 {
		t.Fatalf("a direct import in any file of a product package should be found, got %v", path)
	}
	if path := graph.reaches("wafcore/cmd/agent", adapterPackage); path != nil {
		t.Fatalf("a package without a path to the adapter should pass, got %v", path)
	}
	if !under("wafcore/internal/control/core", "wafcore/internal/control") || under("wafcore/internal/controlplane", "wafcore/internal/control") {
		t.Fatalf("package roots should match whole path elements only")
	}
}
