package main

import "testing"

func TestSplitsAreRecordedAndShareNoAttackText(t *testing.T) {
	tpl, err := readTemplates("../../"+defaultTemplates, "../../"+defaultLocale)
	if err != nil {
		t.Fatal(err)
	}
	var recorded manifest
	if err := loadJSON("../../"+defaultManifest, &recorded); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, split := range splits {
		samples := generate(tpl, split)
		if got := digest(samples); got != recorded.Digests[split] || len(samples) != recorded.Counts[split] {
			t.Fatalf("%s split: digest %s and %d samples, manifest %s and %d", split, got, len(samples), recorded.Digests[split], recorded.Counts[split])
		}
		for _, s := range samples {
			if s.Kind != kindAttack {
				continue
			}
			if split == splitCheck && seen[s.Text] {
				t.Fatalf("attack text of the check split also occurs in the tuning split: %q", s.Text)
			}
			if split == splitTuning {
				seen[s.Text] = true
			}
		}
	}
}
