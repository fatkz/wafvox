package main

import (
	"strings"
	"testing"

	"wafcore/cmd/loadgen/gen"
)

func TestSpecificationIsReadStrictly(t *testing.T) {
	good := `{"target":{"name":"nginx","base_url":"https://nginx:8443","host":"shop.example.com"},"plan":{"rate":50,"warmup_seconds":3,"duration_seconds":15,"max_in_flight":256,"deadline_ms":1000,"sessions":100},"workload":{"class":"search","mix":{"normal":0.8,"validation":0.2},"seed":7,"body_bytes":[0,0],"oversize_bytes":[0,0]}}`
	s, source, err := readSpec(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	if s.Plan.Rate != 50 || s.Target.Host != "shop.example.com" || seconds(s.Plan.DurationSeconds).Seconds() != 15 {
		t.Fatalf("specification: %+v", s)
	}
	kinds := map[string]int{}
	for i := range 500 {
		kinds[source.Item(i).Kind]++
	}
	if kinds[gen.KindNormal] < 350 || kinds[gen.KindValidation] < 60 {
		t.Fatalf("workload of the specification: %v", kinds)
	}
	for name, bad := range map[string]string{
		"unknown field": strings.Replace(good, `"rate":50`, `"rate":50,"burst":9`, 1),
		"no rate":       strings.Replace(good, `"rate":50`, `"rate":0`, 1),
		"no target":     strings.Replace(good, `"base_url":"https://nginx:8443"`, `"base_url":""`, 1),
		"no duration":   strings.Replace(good, `"duration_seconds":15`, `"duration_seconds":0`, 1),
		"bad workload":  strings.Replace(good, `"class":"search"`, `"class":"download"`, 1),
		"bad mix":       strings.Replace(good, `"validation":0.2`, `"validation":0.5`, 1),
		"not json":      "rate=50",
	} {
		if _, _, err := readSpec(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: specification was accepted", name)
		}
	}
}
