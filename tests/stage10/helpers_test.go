package stage10

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"testing"

	"wafcore/tests/kit"
)

const hiddenNote = "HIDDEN-COMMENT-4471"

type client struct {
	t       *testing.T
	base    string
	headers map[string]string
}

func fronts(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{"nginx": kit.Env(t, "NGINX_URL"), "apache": kit.Env(t, "APACHE_URL")}
}

func each(t *testing.T, run func(t *testing.T, c *client)) {
	t.Helper()
	for name, base := range fronts(t) {
		t.Run(name, func(t *testing.T) {
			run(t, &client{t: t, base: base})
		})
	}
}

func (c *client) with(headers map[string]string) *client {
	return &client{t: c.t, base: c.base, headers: headers}
}

func (c *client) send(method, target, contentType string, body []byte) kit.Reply {
	c.t.Helper()
	var reader *bytes.Reader
	req := kit.Request(c.t, method, c.base+target, nil)
	if body != nil {
		reader = bytes.NewReader(body)
		req = kit.Request(c.t, method, c.base+target, reader)
		req.Header.Set("Content-Type", contentType)
	}
	req.Host = kit.Env(c.t, "GATEWAY_HOST")
	for name, value := range c.headers {
		req.Header.Set(name, value)
	}
	return kit.Do(c.t, kit.Client(kit.TLS(c.t, kit.Env(c.t, "GATEWAY_HOST"), false)), req)
}

func form(t *testing.T, title, filename, declared string, data []byte) (string, []byte) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if title != "" {
		if err := writer.WriteField("title", title); err != nil {
			t.Fatal(err)
		}
	}
	header := textproto.MIMEHeader{}
	header.Set("Content-Disposition", `form-data; name="image"; filename="`+filename+`"`)
	header.Set("Content-Type", declared)
	part, err := writer.CreatePart(header)
	if err != nil {
		t.Fatal(err)
	}
	part.Write(data)
	writer.Close()
	return writer.FormDataContentType(), body.Bytes()
}

func (c *client) upload(title, filename, declared string, data []byte) kit.Reply {
	c.t.Helper()
	kind, body := form(c.t, title, filename, declared, data)
	return c.send(http.MethodPost, "/images", kind, body)
}

func gradient(width, height int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 255 / width), G: uint8(y * 255 / height), B: uint8((x + y) % 256), A: 255})
		}
	}
	return img
}

func deep(width, height int) *image.NRGBA64 {
	img := image.NewNRGBA64(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			img.SetNRGBA64(x, y, color.NRGBA64{R: uint16(x * 16), G: uint16(x*16 + 7), B: uint16(65535 - x*16), A: 65535})
		}
	}
	return img
}

func noise(width, height int, seed int64) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	rand.New(rand.NewSource(seed)).Read(img.Pix)
	for index := 3; index < len(img.Pix); index += 4 {
		img.Pix[index] = 255
	}
	return img
}

func encodePNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&out, img); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func encodeJPEG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: 85}); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func chunk(kind string, data []byte) []byte {
	out := make([]byte, 8, 12+len(data))
	binary.BigEndian.PutUint32(out, uint32(len(data)))
	copy(out[4:], kind)
	out = append(out, data...)
	sum := crc32.ChecksumIEEE(out[4:])
	return binary.BigEndian.AppendUint32(out, sum)
}

func annotatedPNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	plain := encodePNG(t, img)
	head := 8 + 25
	out := append([]byte{}, plain[:head]...)
	out = append(out, chunk("tEXt", []byte("Comment\x00"+hiddenNote))...)
	return append(out, plain[head:]...)
}

func annotatedJPEG(t *testing.T, img image.Image) []byte {
	t.Helper()
	plain := encodeJPEG(t, img)
	comment := []byte(hiddenNote)
	segment := []byte{0xff, 0xfe, byte((len(comment) + 2) >> 8), byte(len(comment) + 2)}
	out := append([]byte{}, plain[:2]...)
	out = append(out, segment...)
	out = append(out, comment...)
	return append(out, plain[2:]...)
}

func resized(t *testing.T, data []byte, width, height uint32) []byte {
	t.Helper()
	out := append([]byte{}, data...)
	binary.BigEndian.PutUint32(out[16:], width)
	binary.BigEndian.PutUint32(out[20:], height)
	binary.BigEndian.PutUint32(out[29:], crc32.ChecksumIEEE(out[12:29]))
	return out
}

func problem(t *testing.T, reply kit.Reply) (string, string, string) {
	t.Helper()
	var body struct {
		Error string `json:"error"`
		Code  string `json:"code"`
		Field string `json:"field"`
	}
	kit.JSON(t, reply, &body)
	return body.Error, body.Code, body.Field
}

func leaked(reply kit.Reply, secret string) string {
	if bytes.Contains(reply.Body, []byte(secret)) {
		return "body"
	}
	for name, values := range reply.Header {
		if strings.Contains(name, secret) || strings.Contains(strings.Join(values, "\n"), secret) {
			return "header " + name
		}
	}
	return ""
}

func originUploads(t *testing.T) int {
	t.Helper()
	return len(kit.ShopUploads(t))
}
