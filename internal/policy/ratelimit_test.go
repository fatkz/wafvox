package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func rateRoute(limit *RateLimit) Route {
	return Route{ID: "search-v1", Method: "GET", Path: "/search", Mode: "enforce", Query: []Param{}, AdditionalQuery: "reject", RateLimit: limit}
}

func TestRouteWithoutARateLimitKeepsItsEncoding(t *testing.T) {
	encoded, err := json.Marshal(rateRoute(nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "rate_limit") {
		t.Fatalf("a route without a limit mentions one: %s", encoded)
	}
	if err := rateRoute(nil).validate(); err != nil {
		t.Fatalf("a route without a limit is refused: %v", err)
	}
}

func TestRateLimitSurvivesStrictDecoding(t *testing.T) {
	encoded, err := json.Marshal(rateRoute(&RateLimit{Requests: 120, WindowSeconds: 60, Key: RateKeySession}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"rate_limit":{"requests":120,"window_seconds":60,"key":"session"}`) {
		t.Fatalf("encoded route: %s", encoded)
	}
	var back Route
	if err := strict(encoded, &back); err != nil {
		t.Fatalf("strict decoding refused the route: %v", err)
	}
	if back.RateLimit == nil || *back.RateLimit != (RateLimit{Requests: 120, WindowSeconds: 60, Key: RateKeySession}) {
		t.Fatalf("decoded limit: %+v", back.RateLimit)
	}
	if err := strict([]byte(`{"id":"search-v1","rate_limit":{"requests":1,"window_seconds":1,"key":"address","burst":5}}`), &back); err == nil {
		t.Fatal("an unknown rate limit member was accepted")
	}
}

func TestRateLimitBounds(t *testing.T) {
	valid := []RateLimit{
		{Requests: 1, WindowSeconds: 1, Key: RateKeyAddress},
		{Requests: MaxRateRequests, WindowSeconds: MaxRateWindow, Key: RateKeySession},
	}
	for _, limit := range valid {
		if err := rateRoute(&limit).validate(); err != nil {
			t.Errorf("%+v is refused: %v", limit, err)
		}
	}
	invalid := []RateLimit{
		{Requests: 0, WindowSeconds: 60, Key: RateKeyAddress},
		{Requests: -1, WindowSeconds: 60, Key: RateKeyAddress},
		{Requests: MaxRateRequests + 1, WindowSeconds: 60, Key: RateKeyAddress},
		{Requests: 10, WindowSeconds: 0, Key: RateKeyAddress},
		{Requests: 10, WindowSeconds: MaxRateWindow + 1, Key: RateKeyAddress},
		{Requests: 10, WindowSeconds: 60, Key: ""},
		{Requests: 10, WindowSeconds: 60, Key: "Address"},
		{Requests: 10, WindowSeconds: 60, Key: "header"},
	}
	for _, limit := range invalid {
		err := rateRoute(&limit).validate()
		if err == nil {
			t.Errorf("%+v is accepted", limit)
		} else if !strings.HasPrefix(err.Error(), "search-v1: ") {
			t.Errorf("%+v: error does not name the route: %v", limit, err)
		}
	}
}
