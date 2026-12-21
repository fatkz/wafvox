package stage11

import (
	"net/http"
	"testing"
	"time"

	"wafcore/tests/kit"
)

type protectionItem struct {
	N            int    `json:"n"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	Sent         bool   `json:"sent"`
	PlannedRoute string `json:"planned_route"`
	Word         string `json:"word"`
	Kind         string `json:"kind"`
	Outcome      string `json:"outcome"`
	Status       int    `json:"status"`
	Action       string `json:"action"`
	Forwarded    bool   `json:"forwarded"`
	OriginStatus int    `json:"origin_status"`
	Error        string `json:"error"`
}

type protectionRun struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	FailureCode string `json:"failure_code"`
	Forwarding  bool   `json:"forwarding"`
	Counts      struct {
		Total          int `json:"total"`
		HarmlessPassed int `json:"harmless_passed"`
		AttacksRefused int `json:"attacks_refused"`
		NotRun         int `json:"not_run"`
		Forwarded      int `json:"forwarded"`
		Answered       int `json:"answered"`
	} `json:"counts"`
	Items []protectionItem `json:"items"`
}

type protectionView struct {
	Checklist struct {
		SiteVerified    bool `json:"site_verified"`
		AgentConnected  bool `json:"agent_connected"`
		PublishedRoutes int  `json:"published_routes"`
	} `json:"checklist"`
	Planned int `json:"planned"`
	Skipped []struct {
		Route  string `json:"route"`
		Reason string `json:"reason"`
	} `json:"skipped"`
	CanRun bool           `json:"can_run"`
	Latest *protectionRun `json:"latest"`
}

func TestProtectionTestIsSentByTheSiteAgentAndShowsWhatWasRefused(t *testing.T) {
	w := start(t)
	base := w.lab.Panel.Org("/sites/" + w.lab.Site + "/protection-test")
	var view protectionView
	kit.JSON(t, w.lab.Panel.Do("GET", base, nil), &view)
	if !view.Checklist.SiteVerified || !view.Checklist.AgentConnected || view.Checklist.PublishedRoutes != 4 || view.Planned == 0 || !view.CanRun {
		t.Fatalf("the lab site is ready for a protection test: %+v", view)
	}
	if len(view.Skipped) != 1 || view.Skipped[0].Route != "images-v1" || view.Skipped[0].Reason != "multipart" {
		t.Fatalf("the upload route is named as left out: %+v", view.Skipped)
	}
	reader := w.lab.Panel.Invite("read_only")
	if reply := reader.Do("POST", base+"/runs", nil); reply.Status != http.StatusForbidden {
		t.Fatalf("a read-only member started a protection test: %d %s", reply.Status, reply.Body)
	}
	started := w.lab.Panel.Do("POST", base+"/runs", nil)
	var run protectionRun
	kit.JSON(t, started, &run)
	if started.Status != http.StatusAccepted || run.State != "running" || run.Counts.Total != view.Planned {
		t.Fatalf("start: %d %s", started.Status, started.Body)
	}
	if again := w.lab.Panel.Do("POST", base+"/runs", nil); again.Status != http.StatusConflict {
		t.Fatalf("a second run while one is running: %d %s", again.Status, again.Body)
	}
	deadline := time.Now().Add(110 * time.Second)
	for run.State == "running" {
		if time.Now().After(deadline) {
			t.Fatalf("the run did not end: %+v", run.Counts)
		}
		time.Sleep(2 * time.Second)
		kit.JSON(t, reader.Do("GET", base+"/runs/"+run.ID, nil), &run)
	}
	if run.State != "finished" || run.FailureCode != "" || !run.Forwarding || run.Counts.NotRun != 0 {
		t.Fatalf("the run ended as %s %s: %+v", run.State, run.FailureCode, run.Counts)
	}
	if run.Counts.HarmlessPassed == 0 || run.Counts.AttacksRefused == 0 || run.Counts.Forwarded == 0 || run.Counts.Answered != run.Counts.Forwarded {
		t.Fatalf("counts: %+v", run.Counts)
	}
	seen := map[string]bool{}
	for _, item := range run.Items {
		if item.Forwarded && item.Method != http.MethodGet {
			t.Fatalf("a request that is not a GET reached the application: %+v", item)
		}
		if item.Forwarded && item.Outcome != "harmless_passed" && item.Outcome != "attack_passed" && item.Outcome != "attack_observed" {
			t.Fatalf("a refused request reached the application: %+v", item)
		}
		switch {
		case item.PlannedRoute == "search-v1" && item.Word == "baseline":
			seen["baseline"] = true
			if item.Outcome != "harmless_passed" || !item.Forwarded || item.OriginStatus != http.StatusOK || item.Status != http.StatusOK {
				t.Fatalf("the harmless search was not answered by the application: %+v", item)
			}
		case item.PlannedRoute == "search-v1" && item.Word == "script-tag":
			seen["script"] = true
			if item.Outcome != "attack_refused" || item.Forwarded || item.Action != "block" || item.OriginStatus != 0 {
				t.Fatalf("the script in the search text was not refused before the application: %+v", item)
			}
		case item.PlannedRoute == "contact-v1" && item.Word == "baseline":
			seen["contact"] = true
			if item.Outcome != "harmless_passed" || item.Forwarded || item.Sent {
				t.Fatalf("a POST request is decided and never sent on: %+v", item)
			}
		case item.PlannedRoute == "" && item.Kind == "attack":
			seen["unknown"] = true
			if item.Outcome != "attack_refused" || item.Forwarded {
				t.Fatalf("a path without a route was not refused: %+v", item)
			}
		}
	}
	for _, name := range []string{"baseline", "script", "contact", "unknown"} {
		if !seen[name] {
			t.Fatalf("the run has no %s item: %d items", name, len(run.Items))
		}
	}
	kit.JSON(t, reader.Do("GET", base, nil), &view)
	if view.Latest == nil || view.Latest.ID != run.ID || view.Latest.State != "finished" || view.CanRun {
		t.Fatalf("a reader sees the latest run and cannot start one: %+v", view.Latest)
	}
}
