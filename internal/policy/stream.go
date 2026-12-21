package policy

import "fmt"

const (
	StreamWebSocket = "websocket"
	StreamSSE       = "sse"
)

var StreamKinds = []string{StreamWebSocket, StreamSSE}

func (r Route) validateStream() error {
	switch r.Stream {
	case "":
		return nil
	case StreamWebSocket:
		if r.Method != "GET" {
			return fmt.Errorf("%s: a websocket stream opens with GET, not %s", r.ID, r.Method)
		}
		if r.Body != nil {
			return fmt.Errorf("%s: a websocket stream cannot carry a body definition", r.ID)
		}
	case StreamSSE:
		if r.Method != "GET" && r.Method != "POST" {
			return fmt.Errorf("%s: an event stream opens with GET or POST, not %s", r.ID, r.Method)
		}
		if r.Body != nil && r.Body.Kind == BodyMultipart {
			return fmt.Errorf("%s: an event stream cannot carry a multipart body definition", r.ID)
		}
	default:
		return fmt.Errorf("%s: unknown stream kind: %q", r.ID, r.Stream)
	}
	if r.Response != nil {
		return fmt.Errorf("%s: response inspection does not apply to a %s stream", r.ID, r.Stream)
	}
	return nil
}
