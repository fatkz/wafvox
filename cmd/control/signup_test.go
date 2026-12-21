package main

import "testing"

func TestSignupSettingDefaultsToClosed(t *testing.T) {
	for _, values := range []map[string]string{{}, {"CONTROL_SIGNUP": ""}, {"CONTROL_SIGNUP": "closed"}} {
		open, err := signupOpen(environment(values))
		if err != nil || open {
			t.Fatalf("CONTROL_SIGNUP %v: open %v, error %v", values, open, err)
		}
	}
}

func TestSignupSettingOpens(t *testing.T) {
	open, err := signupOpen(environment(map[string]string{"CONTROL_SIGNUP": "open"}))
	if err != nil || !open {
		t.Fatalf("CONTROL_SIGNUP open: open %v, error %v", open, err)
	}
}

func TestSignupSettingRejectsOtherValues(t *testing.T) {
	for _, value := range []string{"1", "true", "Open", "on", " open", "closed,open"} {
		open, err := signupOpen(environment(map[string]string{"CONTROL_SIGNUP": value}))
		if err == nil || open {
			t.Fatalf("CONTROL_SIGNUP %q was accepted: open %v", value, open)
		}
		if err.Error() != "CONTROL_SIGNUP must be closed or open" {
			t.Fatalf("CONTROL_SIGNUP %q error: %v", value, err)
		}
	}
}
