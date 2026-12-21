package aisample

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func valid() Sample {
	return Sample{
		ID: "smp_01HZX3J9K2M4N6P8Q0R2S4T6V8", At: time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC), RouteID: "search-v1", PolicyVersion: "rev-1", Trigger: TriggerUncertain,
		Field:   Field{Name: "q", Location: "query", Type: "string", Length: 14, Purpose: "Free text product search"},
		Excerpt: "garden chairs", Redactions: 0, Truncated: false,
		Outline: Outline{
			Method: "GET", Route: "/search", Action: "allow", Reason: "POLICY_OK",
			Params: []Shape{{Name: "q", Location: "query", Type: "string", Length: 14}, {Name: "page", Location: "query", Type: "integer", Length: 1}},
		},
	}
}

func TestValidSampleRoundTripsThroughJSON(t *testing.T) {
	sample := valid()
	sample.Outline.BodyKind, sample.Outline.BodyBytes = "multipart", 2_097_152
	sample.Outline.Files = []FileShape{{Field: "image", Extension: "png", DeclaredType: "image/png", DetectedType: "image/png", Size: 2_000_000}}
	if err := sample.Validate(); err != nil {
		t.Fatalf("valid sample refused: %v", err)
	}
	data, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > MaxEncoded {
		t.Fatalf("encoded sample is %d bytes", len(data))
	}
	var back Sample
	if err := json.Unmarshal(data, &back); err != nil || back.Validate() != nil || back.Outline.Files[0].Size != 2_000_000 || back.Field.Purpose != sample.Field.Purpose {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	for _, forbidden := range []string{"value", "content", "bytes\"", "cookie", "address", "session"} {
		if strings.Contains(strings.ToLower(string(data)), forbidden) && forbidden != "bytes\"" {
			t.Fatalf("encoded sample carries a %q member: %s", forbidden, data)
		}
	}
}

func TestSampleLimitsAreEnforced(t *testing.T) {
	long := strings.Repeat("a", MaxExcerptRunes+1)
	cases := map[string]func(*Sample){
		"missing id":             func(s *Sample) { s.ID = "" },
		"id with another prefix": func(s *Sample) { s.ID = "req_01HZX3J9K2M4N6P8Q0R2S4T6V8" },
		"unknown trigger":        func(s *Sample) { s.Trigger = "always" },
		"excerpt too long":       func(s *Sample) { s.Excerpt = long },
		"excerpt with a control": func(s *Sample) { s.Excerpt = "abc\x00def" },
		"invalid text":           func(s *Sample) { s.Excerpt = "abc\xffdef" },
		"field without a name":   func(s *Sample) { s.Field.Name = "" },
		"unknown location":       func(s *Sample) { s.Field.Location = "cookie" },
		"header field":           func(s *Sample) { s.Field.Location = "header" },
		"file as reviewed field": func(s *Sample) { s.Field.Type = "file" },
		"sensitive field name":   func(s *Sample) { s.Field.Name = "password" },
		"sensitive outline name": func(s *Sample) { s.Outline.Params[1].Name = "api_key" },
		"too many parameters": func(s *Sample) {
			for index := 0; index < MaxParams; index++ {
				s.Outline.Params = append(s.Outline.Params, Shape{Name: "p" + string(rune('a'+index%26)) + strings.Repeat("x", index/26), Location: "query", Type: "string"})
			}
		},
		"too many files": func(s *Sample) {
			for index := 0; index <= MaxFiles; index++ {
				s.Outline.Files = append(s.Outline.Files, FileShape{Field: "f", Extension: "png", DeclaredType: "image/png", Size: 1})
			}
		},
		"file extension with a path": func(s *Sample) { s.Outline.Files = []FileShape{{Field: "image", Extension: "../png", Size: 1}} },
		"file type with parameters": func(s *Sample) {
			s.Outline.Files = []FileShape{{Field: "image", Extension: "png", DeclaredType: "image/png; name=secret.png", Size: 1}}
		},
		"negative size":               func(s *Sample) { s.Outline.Files = []FileShape{{Field: "image", Extension: "png", Size: -1}} },
		"method outside the list":     func(s *Sample) { s.Outline.Method = "TRACE" },
		"route with a query":          func(s *Sample) { s.Outline.Route = "/search?q=1" },
		"purpose too long":            func(s *Sample) { s.Field.Purpose = strings.Repeat("p", MaxPurposeRunes+1) },
		"negative length":             func(s *Sample) { s.Field.Length = -1 },
		"zero time":                   func(s *Sample) { s.At = time.Time{} },
		"reason that is not a code":   func(s *Sample) { s.Outline.Reason = "blocked because of <script>" },
		"route id that is not a slug": func(s *Sample) { s.RouteID = "search v1" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			sample := valid()
			mutate(&sample)
			if err := sample.Validate(); err == nil {
				t.Fatalf("invalid sample accepted: %+v", sample)
			}
		})
	}
}

func TestSamplingSettingsAreBounded(t *testing.T) {
	if (Sampling{}).Active() {
		t.Fatal("zero settings are active")
	}
	good := Sampling{Enabled: true, RandomPerMillion: 1000, UncertainPerMillion: 1_000_000, PerMinute: 60, Queue: 256}
	if err := good.Validate(); err != nil || !good.Active() {
		t.Fatalf("valid settings refused: %v", err)
	}
	for name, bad := range map[string]Sampling{
		"share above one":      {Enabled: true, RandomPerMillion: 1_000_001, PerMinute: 1, Queue: 1},
		"negative share":       {Enabled: true, UncertainPerMillion: -1, PerMinute: 1, Queue: 1},
		"minute limit too big": {Enabled: true, RandomPerMillion: 1, PerMinute: MaxPerMinute + 1, Queue: 1},
		"queue too big":        {Enabled: true, RandomPerMillion: 1, PerMinute: 1, Queue: MaxQueue + 1},
		"enabled without rate": {Enabled: true, RandomPerMillion: 1, PerMinute: 0, Queue: 1},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if (Sampling{Enabled: true, PerMinute: 10, Queue: 10}).Active() {
		t.Fatal("settings without any share are active")
	}
}
