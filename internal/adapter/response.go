package adapter

import (
	"net/http"
	"strconv"
)

const responseLimit = 60 << 10

type tracker struct {
	http.ResponseWriter
	status int
}

func (t *tracker) WriteHeader(code int) {
	if t.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		t.status = code
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *tracker) Write(p []byte) (int, error) {
	if t.status == 0 {
		t.status = http.StatusOK
	}
	return t.ResponseWriter.Write(p)
}

func (t *tracker) Flush() {
	if f, ok := t.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (t *tracker) Unwrap() http.ResponseWriter {
	return t.ResponseWriter
}

type capture struct {
	dst       http.ResponseWriter
	stats     *counters
	buf       []byte
	status    int
	streaming bool
}

func (c *capture) Header() http.Header {
	return c.dst.Header()
}

func (c *capture) eligible() bool {
	if c.status < 200 || c.status > 299 {
		return false
	}
	header := c.dst.Header()
	if len(header["Content-Encoding"]) != 0 || len(header["Trailer"]) != 0 || !jsonMedia(header["Content-Type"]) {
		return false
	}
	if length := header.Get("Content-Length"); length != "" {
		n, err := strconv.ParseInt(length, 10, 64)
		return err == nil && n <= responseLimit
	}
	return true
}

func (c *capture) flush() {
	c.streaming = true
	c.dst.WriteHeader(c.status)
	if len(c.buf) != 0 {
		c.dst.Write(c.buf)
		c.buf = nil
	}
}

func (c *capture) release() {
	c.stats.responseUnchecked.Add(1)
	c.flush()
}

func (c *capture) WriteHeader(code int) {
	if c.status != 0 || code < 200 {
		return
	}
	c.status = code
	if !c.eligible() {
		c.release()
	}
}

func (c *capture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.WriteHeader(http.StatusOK)
	}
	if !c.streaming {
		if len(c.buf)+len(p) <= responseLimit {
			c.buf = append(c.buf, p...)
			return len(p), nil
		}
		c.release()
	}
	return c.dst.Write(p)
}

func (c *capture) Flush() {
	if !c.streaming {
		return
	}
	if f, ok := c.dst.(http.Flusher); ok {
		f.Flush()
	}
}
