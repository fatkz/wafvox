package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type entry struct {
	Module  string `json:"module"`
	Version string `json:"version"`
	License string `json:"license"`
	File    string `json:"file"`
}

func licenseFile(dir string) (string, []byte) {
	items, err := os.ReadDir(dir)
	if err != nil {
		return "", nil
	}
	names := []string{}
	for _, item := range items {
		upper := strings.ToUpper(item.Name())
		if item.Type().IsRegular() && (strings.HasPrefix(upper, "LICENSE") || strings.HasPrefix(upper, "LICENCE") || strings.HasPrefix(upper, "COPYING")) {
			names = append(names, item.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil {
			return name, data
		}
	}
	return "", nil
}

func main() {
	cmd := exec.Command("go", "list", "-deps", "-test", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}", "./...")
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "module list could not be read")
		os.Exit(1)
	}
	seen := map[string]bool{}
	entries := []entry{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) != 3 || seen[parts[0]] {
			continue
		}
		seen[parts[0]] = true
		item := entry{Module: parts[0], Version: parts[1], License: "NOT_DOWNLOADED"}
		if parts[2] != "" {
			item.License = "UNKNOWN"
			name, data := licenseFile(parts[2])
			if data != nil {
				item.File = name
				item.License = Classify(string(data))
			}
		}
		entries = append(entries, item)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Module < entries[j].Module })
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)
	for _, item := range entries {
		if err := enc.Encode(item); err != nil {
			os.Exit(1)
		}
	}
}
