package main

import "testing"

func TestScanMemoSettingIsOnByDefaultAndParsedStrictly(t *testing.T) {
	cases := []struct {
		value string
		want  bool
		ok    bool
	}{{"", true, true}, {"on", true, true}, {"off", false, true}, {"OFF", false, false}, {"no", false, false}, {"0", false, false}, {" on", false, false}}
	for _, tc := range cases {
		got, err := scanMemoSetting(func(name string) string {
			if name != "AGENT_SCAN_MEMO" {
				t.Fatalf("unexpected setting %s", name)
			}
			return tc.value
		})
		if (err == nil) != tc.ok || got != tc.want {
			t.Fatalf("AGENT_SCAN_MEMO=%q: %v %v", tc.value, got, err)
		}
	}
}
