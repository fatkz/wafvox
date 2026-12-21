package httpx

import (
	"io"
	"net/http"
)

const DrainLimit = 256 << 10

func Drain(r *http.Request) {
	if !r.Close || r.ProtoMajor != 1 || r.ContentLength == 0 || r.Body == nil || r.Body == http.NoBody || r.Header.Get("Expect") != "" {
		return
	}
	io.CopyN(io.Discard, r.Body, DrainLimit)
}
