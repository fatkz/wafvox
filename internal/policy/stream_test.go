package policy

import "testing"

func TestStreamFieldIsValidated(t *testing.T) {
	base := Route{ID: "ws-v1", Method: "GET", Path: "/ws", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Stream: StreamWebSocket}
	if err := base.validate(); err != nil {
		t.Fatalf("valid websocket route rejected: %v", err)
	}
	sse := Route{ID: "sse-v1", Method: "GET", Path: "/events", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Stream: StreamSSE}
	if err := sse.validate(); err != nil {
		t.Fatalf("valid SSE route rejected: %v", err)
	}
	for name, route := range map[string]Route{
		"bad kind": {ID: "bad-v1", Method: "GET", Path: "/bad", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Stream: "grpc"},
		"ws POST":  {ID: "ws-post-v1", Method: "POST", Path: "/ws", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Stream: StreamWebSocket},
		"ws body": {ID: "ws-body-v1", Method: "GET", Path: "/ws", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Stream: StreamWebSocket,
			Body: &Body{Kind: "json", MaxBytes: 1024, Required: false, Additional: "reject", Fields: []Param{}}},
		"ws response": {ID: "ws-resp-v1", Method: "GET", Path: "/ws", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Stream: StreamWebSocket,
			Response: &Response{Fields: []string{"id"}}},
		"sse DELETE": {ID: "sse-del-v1", Method: "DELETE", Path: "/events", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Stream: StreamSSE},
		"sse response": {ID: "sse-resp-v1", Method: "GET", Path: "/events", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Stream: StreamSSE,
			Response: &Response{Fields: []string{"id"}}},
	} {
		if err := route.validate(); err == nil {
			t.Fatalf("%s: invalid route was accepted", name)
		}
	}
}
