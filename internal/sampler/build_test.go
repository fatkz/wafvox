package sampler

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"wafcore/internal/aisample"
)

func TestSensitiveNamesNeverLeaveTheAgent(t *testing.T) {
	const rounds = 120
	limits := settings(1_000_000, 1_000_000)
	limits.Queue = aisample.MaxQueue
	r := build(t, limits, func(cfg *Config) { cfg.Random = spread(rounds) })
	r.run(t)
	hidden := []string{"password", "api_key", "session_id", "card_number", "userToken", "Authorization", "pin", "csrf", "cvv"}
	c := Candidate{
		RouteID: "account-v1", PolicyVersion: "rev-7", Method: "POST", Route: "/account", BodyKind: "form", BodyBytes: 300,
		Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK",
	}
	for index, name := range hidden {
		c.Params = append(c.Params, Param{Name: name, Location: "body", Type: "string", Review: true, Purpose: "Held back", Value: marker(index)})
	}
	c.Params = append(c.Params, Param{Name: "note", Location: "body", Type: "string", Review: true, Value: "plain words"})
	for i := 0; i < rounds; i++ {
		r.clock.Advance(time.Second)
		if !r.Offer(c, aisample.TriggerRandom) {
			t.Fatalf("offer %d was refused: %+v", i, r.Stats())
		}
	}
	samples := r.await(t, rounds)
	for _, sample := range samples {
		if sample.Field.Name != "note" || len(sample.Outline.Params) != 1 || sample.Outline.Params[0].Name != "note" {
			t.Fatalf("a sensitive parameter reached a sample: field %+v outline %+v", sample.Field, sample.Outline.Params)
		}
	}
	wire := strings.ToLower(encode(t, r.sink.batches))
	for index, name := range hidden {
		if strings.Contains(wire, `"`+strings.ToLower(name)+`"`) {
			t.Fatalf("the encoded batch names the sensitive parameter %q", name)
		}
		if strings.Contains(wire, marker(index)) {
			t.Fatalf("the encoded batch carries the value of %q", name)
		}
	}
	before := r.Stats()
	for _, name := range hidden {
		finding := c
		finding.WouldAction, finding.Origin, finding.Reason, finding.Field = "block", "validation", "PARAM_PATTERN", "body."+name
		if r.Offer(finding, aisample.TriggerUncertain) {
			t.Fatalf("a finding on the sensitive parameter %q was accepted", name)
		}
	}
	only := c
	only.Params = c.Params[:len(hidden)]
	if r.Offer(only, aisample.TriggerRandom) {
		t.Fatalf("a candidate with only sensitive parameters was accepted")
	}
	after := r.Stats()
	if after.Unusable-before.Unusable != uint64(len(hidden)+1) || after.Accepted != before.Accepted {
		t.Fatalf("sensitive candidates were not counted as unusable: before %+v after %+v", before, after)
	}
}

func TestExcerptMasksCredentialEmailAndLongNumber(t *testing.T) {
	r := build(t, settings(1_000_000, 0), nil)
	r.run(t)
	credential := "sk-" + strings.Repeat("t", 24)
	address := "pat.doe" + "@" + "example.org"
	value := "write to " + address + " using " + credential + " and charge 4111 1111 1111 1111 for order 123456789012 today"
	if !r.Offer(search(value), aisample.TriggerRandom) {
		t.Fatalf("the candidate was refused: %+v", r.Stats())
	}
	sample := r.await(t, 1)[0]
	for _, raw := range []string{credential, "pat.doe", "example.org", "4111", "1111", "123456789012"} {
		if strings.Contains(sample.Excerpt, raw) {
			t.Fatalf("excerpt still carries %q: %q", raw, sample.Excerpt)
		}
	}
	for _, placeholder := range []string{"[redacted:email]", "[redacted:key]", "[redacted:number]"} {
		if !strings.Contains(sample.Excerpt, placeholder) {
			t.Fatalf("excerpt lacks the placeholder %s: %q", placeholder, sample.Excerpt)
		}
	}
	if !strings.HasPrefix(sample.Excerpt, "write to ") || !strings.HasSuffix(sample.Excerpt, " today") {
		t.Fatalf("ordinary words around the masked parts were lost: %q", sample.Excerpt)
	}
	if sample.Redactions != 4 || sample.Truncated || sample.Field.Length != len(value) {
		t.Fatalf("masking facts are wrong: redactions=%d truncated=%v length=%d", sample.Redactions, sample.Truncated, sample.Field.Length)
	}
	if strings.Contains(encode(t, r.sink.batches), credential) {
		t.Fatalf("the encoded batch carries the credential")
	}
}

func TestExcerptIsBoundedAndMarkedTruncated(t *testing.T) {
	r := build(t, settings(1_000_000, 0), nil)
	r.run(t)
	value := strings.Repeat("word ", 4000)
	if !r.Offer(search(value), aisample.TriggerRandom) {
		t.Fatalf("the candidate was refused: %+v", r.Stats())
	}
	sample := r.await(t, 1)[0]
	if count := utf8.RuneCountInString(sample.Excerpt); count == 0 || count > aisample.MaxExcerptRunes {
		t.Fatalf("excerpt has %d characters, limit is %d", count, aisample.MaxExcerptRunes)
	}
	if !sample.Truncated || sample.Field.Length != len(value) || !strings.HasPrefix(value, sample.Excerpt) {
		t.Fatalf("a long value was not reported as a truncated prefix: truncated=%v length=%d", sample.Truncated, sample.Field.Length)
	}
}

func TestPersonalDataCutAtTheExcerptEdgeIsNotLeaked(t *testing.T) {
	address := "pat.doe" + "@" + "example.org"
	cases := map[string]string{
		"address": address,
		"number":  "4111111111111111",
	}
	for name, secret := range cases {
		for inside := 1; inside < len(secret); inside++ {
			r := build(t, settings(1_000_000, 0), nil)
			stop := r.run(t)
			filler := strings.Repeat("a ", (aisample.MaxExcerptRunes-inside)/2)
			if (aisample.MaxExcerptRunes-inside)%2 == 1 {
				filler = "b" + filler
			}
			value := filler + secret + strings.Repeat(" tail", 40)
			if !r.Offer(search(value), aisample.TriggerRandom) {
				t.Fatalf("%s with %d characters inside the excerpt was refused: %+v", name, inside, r.Stats())
			}
			sample := r.await(t, 1)[0]
			stop()
			rest := strings.TrimPrefix(sample.Excerpt, filler)
			if rest == sample.Excerpt {
				t.Fatalf("%s case %d lost the ordinary prefix: %q", name, inside, sample.Excerpt)
			}
			if name == "address" && inside > len("pat.doe") && !strings.HasPrefix(rest, "[redacted:") && rest != "" {
				t.Fatalf("a cut address is visible with %d characters inside the excerpt: %q", inside, rest)
			}
			if name == "number" && inside >= 4 && !strings.HasPrefix(rest, "[redacted:") && rest != "" {
				t.Fatalf("a cut number is visible with %d digits inside the excerpt: %q", inside, rest)
			}
			if count := utf8.RuneCountInString(sample.Excerpt); count > aisample.MaxExcerptRunes || !sample.Truncated {
				t.Fatalf("%s case %d: excerpt has %d characters, truncated=%v", name, inside, count, sample.Truncated)
			}
		}
	}
}

func TestControlCharactersBecomeVisiblePictures(t *testing.T) {
	r := build(t, settings(0, 1_000_000), nil)
	r.run(t)
	value := "name\r\nSet-Up: x\x00y\x1bz\x7f\tend\xff"
	if !r.Offer(observed("query.q", value), aisample.TriggerUncertain) {
		t.Fatalf("a value with control characters was refused: %+v", r.Stats())
	}
	sample := r.await(t, 1)[0]
	want := "name\u240d\nSet-Up: x\u2400y\u241bz\u2421\tend\ufffd"
	if sample.Excerpt != want {
		t.Fatalf("excerpt is %q, want %q", sample.Excerpt, want)
	}
	if sample.Field.Length != len(value) {
		t.Fatalf("length is %d, want the %d bytes of the original value", sample.Field.Length, len(value))
	}
}

func TestOutlineCarriesShapesAndNeverValues(t *testing.T) {
	r := build(t, settings(0, 1_000_000), nil)
	r.run(t)
	c := Candidate{
		RouteID: "orders-v2", PolicyVersion: "rev-7", Method: "PATCH", Route: "/orders/{id}", BodyKind: "json", BodyBytes: 512,
		Action: "allow", WouldAction: "block", Origin: "validation", Reason: "PARAM_TOO_LONG", Field: "body.note",
		Params: []Param{
			{Name: "id", Location: "path", Type: "integer", Value: "90210"},
			{Name: "expand", Location: "query", Type: "boolean", Value: "true"},
			{Name: "note", Location: "body", Type: "string", Review: true, Purpose: strings.Repeat("p", 260) + "\x01", Value: "leave at the " + marker(1)},
			{Name: "amount", Location: "body", Type: "number", Value: "19.990001"},
			{Name: "gift.message", Location: "body", Type: "string", Review: true, Value: marker(2)},
			{Name: "trace", Location: "header", Type: "string", Review: true, Value: marker(3)},
			{Name: "shape", Location: "body", Type: "object", Value: marker(4)},
			{Name: "bad name", Location: "body", Type: "string", Review: true, Value: marker(5)},
			{Name: "missing", Location: "body", Type: "string", Review: true, Value: ""},
		},
	}
	if !r.Offer(c, aisample.TriggerUncertain) {
		t.Fatalf("the candidate was refused: %+v", r.Stats())
	}
	sample := r.await(t, 1)[0]
	want := []aisample.Shape{
		{Name: "id", Location: "path", Type: "integer", Length: 5},
		{Name: "expand", Location: "query", Type: "boolean", Length: 4},
		{Name: "note", Location: "body", Type: "string", Length: len(c.Params[2].Value)},
		{Name: "amount", Location: "body", Type: "number", Length: 9},
		{Name: "gift.message", Location: "body", Type: "string", Length: len(marker(2))},
		{Name: "missing", Location: "body", Type: "string", Length: 0},
	}
	if len(sample.Outline.Params) != len(want) {
		t.Fatalf("outline has %d parameters, want %d: %+v", len(sample.Outline.Params), len(want), sample.Outline.Params)
	}
	for index, shape := range want {
		if sample.Outline.Params[index] != shape {
			t.Fatalf("outline parameter %d is %+v, want %+v", index, sample.Outline.Params[index], shape)
		}
	}
	if sample.Field.Purpose != strings.Repeat("p", aisample.MaxPurposeRunes) {
		t.Fatalf("purpose was not bounded to %d characters: %d", aisample.MaxPurposeRunes, utf8.RuneCountInString(sample.Field.Purpose))
	}
	if sample.Excerpt != c.Params[2].Value || sample.Outline.Action != "allow" || sample.Outline.Reason != "PARAM_TOO_LONG" {
		t.Fatalf("sample does not describe the finding: %+v", sample)
	}
	wire := encode(t, sample)
	for _, value := range []string{"90210", "19.990001", marker(2), marker(3), marker(4), marker(5)} {
		if strings.Contains(wire, value) {
			t.Fatalf("the encoded sample carries a parameter value %q: %s", value, wire)
		}
	}
}

func TestOutlineIsCappedAndKeepsTheReviewedField(t *testing.T) {
	r := build(t, settings(0, 1_000_000), nil)
	r.run(t)
	c := observed("query.q", "a' or 1=1")
	c.Params = nil
	for i := 0; i < 60; i++ {
		c.Params = append(c.Params, Param{Name: "extra" + strings.Repeat("x", i), Location: "query", Type: "string", Review: true, Value: "v"})
	}
	c.Params = append(c.Params, Param{Name: "q", Location: "query", Type: "string", Review: true, Value: "a' or 1=1"})
	if !r.Offer(c, aisample.TriggerUncertain) {
		t.Fatalf("the candidate was refused: %+v", r.Stats())
	}
	sample := r.await(t, 1)[0]
	if len(sample.Outline.Params) != aisample.MaxParams {
		t.Fatalf("outline has %d parameters, want the cap of %d", len(sample.Outline.Params), aisample.MaxParams)
	}
	found := false
	for _, shape := range sample.Outline.Params {
		found = found || shape.Name == "q"
	}
	if !found {
		t.Fatalf("the reviewed field is missing from a capped outline: %+v", sample.Outline.Params)
	}
}

func TestLargeFileContributesOnlyDerivedFacts(t *testing.T) {
	r := build(t, settings(1_000_000, 0), nil)
	r.run(t)
	const size = 2 << 20
	content := bytes.Repeat([]byte("PIXELDATA-"+marker(7)+"-"), size/20+1)[:size]
	copy(content, "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	c := Candidate{
		RouteID: "upload-v1", PolicyVersion: "rev-7", Method: "POST", Route: "/upload", BodyKind: "multipart", BodyBytes: size + 400,
		Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "POLICY_OK",
		Params: []Param{{Name: "title", Location: "body", Type: "string", Review: true, Value: "Summer trip"}},
		Files: []File{
			{Field: "image", Filename: "Holiday.Album.PNG", DeclaredType: "Image/PNG; name=\"Holiday.Album.PNG\"", Head: content, Size: size},
			{Field: "scan", Filename: "invoice", DeclaredType: "not a media type", Head: []byte("%PDF-1.7\n"), Size: 9},
			{Field: "bad field", Filename: "x.gif", DeclaredType: "image/gif", Head: []byte("GIF89a"), Size: 6},
			{Field: "a", Filename: "a.jpeg", DeclaredType: "image/jpeg", Head: []byte{0xff, 0xd8, 0xff, 0xe0}, Size: -5},
			{Field: "b", Filename: "b.zip", DeclaredType: "application/zip", Head: []byte("PK\x03\x04"), Size: 4},
			{Field: "c", Filename: "c.webp", DeclaredType: "image/webp", Head: []byte("RIFF\x10\x00\x00\x00WEBPVP8 "), Size: 16},
			{Field: "d", Filename: "d.gif", DeclaredType: "image/gif", Head: []byte("GIF89a"), Size: 6},
		},
	}
	if !r.Offer(c, aisample.TriggerRandom) {
		t.Fatalf("an upload candidate was refused: %+v", r.Stats())
	}
	sample := r.await(t, 1)[0]
	want := []aisample.FileShape{
		{Field: "image", Extension: "png", DeclaredType: "image/png", DetectedType: "image/png", Size: size},
		{Field: "scan", Extension: "", DeclaredType: "", DetectedType: "application/pdf", Size: 9},
		{Field: "a", Extension: "jpeg", DeclaredType: "image/jpeg", DetectedType: "image/jpeg", Size: 0},
		{Field: "b", Extension: "zip", DeclaredType: "application/zip", DetectedType: "application/zip", Size: 4},
	}
	if len(sample.Outline.Files) != len(want) {
		t.Fatalf("outline has %d files, want %d: %+v", len(sample.Outline.Files), len(want), sample.Outline.Files)
	}
	for index, shape := range want {
		if sample.Outline.Files[index] != shape {
			t.Fatalf("file %d is %+v, want %+v", index, sample.Outline.Files[index], shape)
		}
	}
	wire := encode(t, sample)
	if len(wire) >= aisample.MaxEncoded {
		t.Fatalf("a sample with a %d byte file encodes to %d bytes", size, len(wire))
	}
	for _, leaked := range []string{"PIXELDATA", marker(7), "Holiday", "Album", "IHDR", "invoice"} {
		if strings.Contains(wire, leaked) {
			t.Fatalf("the encoded sample carries %q from the file: %s", leaked, wire)
		}
	}
	if sample.Outline.BodyBytes != size+400 || sample.Field.Name != "title" {
		t.Fatalf("upload outline is wrong: %+v", sample)
	}
}

func TestFileHeadIsNotReadPastThirtyTwoBytes(t *testing.T) {
	limits := settings(1_000_000, 0)
	limits.Queue = aisample.MaxQueue
	r := build(t, limits, nil)
	head := make([]byte, 4096)
	copy(head[HeadBytes:], "%PDF-1.7 GIF89a \x89PNG\r\n\x1a\n")
	if got := detect(head); got != "" {
		t.Fatalf("a signature after byte %d was recognised as %q", HeadBytes, got)
	}
	copy(head, "GIF89a")
	if got := detect(head); got != "image/gif" {
		t.Fatalf("a signature in the first bytes was reported as %q", got)
	}
	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			head[HeadBytes+i%(len(head)-HeadBytes)] = byte(i)
		}
	}()
	c := search("garden chairs")
	c.Method, c.BodyKind = "POST", "multipart"
	c.Files = []File{{Field: "image", Filename: "a.gif", DeclaredType: "image/gif", Head: head, Size: int64(len(head))}}
	accepted := 0
	for i := 0; i < 300; i++ {
		r.clock.Advance(time.Second)
		if r.Offer(c, aisample.TriggerRandom) {
			accepted++
		}
	}
	close(stop)
	writer.Wait()
	if accepted != 300 {
		t.Fatalf("only %d of 300 upload candidates were accepted: %+v", accepted, r.Stats())
	}
	r.run(t)
	for _, sample := range r.await(t, 300) {
		if len(sample.Outline.Files) != 1 || sample.Outline.Files[0].DetectedType != "image/gif" {
			t.Fatalf("file facts changed while the tail of the buffer was rewritten: %+v", sample.Outline.Files)
		}
	}
}

func TestFileFactsAreNormalised(t *testing.T) {
	extensions := map[string]string{
		"photo.PNG": "png", "archive.tar.GZ": "gz", "noextension": "", "trailing.": "", ".profile": "profile",
		"report.verylongext": "", "odd.p-g": "", "dir.d/file": "", "a.JPEG": "jpeg", "": "", "x.12345678": "12345678", "x.123456789": "",
		"unicode.\u00e9x": "",
	}
	for filename, want := range extensions {
		if got := extension(filename); got != want {
			t.Fatalf("extension of %q is %q, want %q", filename, got, want)
		}
	}
	signatures := map[string]string{
		"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR":  "image/png",
		"\xff\xd8\xff\xe0\x00\x10JFIF":         "image/jpeg",
		"GIF87a\x01\x00":                       "image/gif",
		"GIF89a\x01\x00":                       "image/gif",
		"%PDF-1.4\n%":                          "application/pdf",
		"PK\x03\x04\x14\x00":                   "application/zip",
		"RIFF\x24\x00\x00\x00WEBPVP8L":         "image/webp",
		"\x7fELF\x02\x01\x01\x00":              "application/x-elf",
		"MZ\x90\x00\x03\x00\x00\x00\x04\x00":   "application/x-msdownload",
		"<html><body>":                         "text/html",
		"\x00\x01\x02\x03\x04\x05\x06\x07\x08": "",
		"":                                     "",
		"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00": "application/x-gzip",
	}
	for head, want := range signatures {
		if got := detect([]byte(head)); got != want {
			t.Fatalf("type of %q is %q, want %q", head, got, want)
		}
	}
}

func TestMaskerRefusalMakesTheCandidateUnusable(t *testing.T) {
	r := build(t, settings(1_000_000, 0), func(cfg *Config) { cfg.Masker = masker(t, "title") })
	r.run(t)
	if !r.Offer(search("garden chairs"), aisample.TriggerRandom) {
		t.Fatalf("the candidate was refused before masking: %+v", r.Stats())
	}
	stats := r.settle(t, func(s Stats) bool { return s.Unusable == 1 })
	if stats.Accepted != 1 || stats.Sent != 0 || r.sink.count() != 0 {
		t.Fatalf("a field outside the allow list was sent: %+v", stats)
	}
	if err := r.SetMasker(masker(t, "q")); err != nil {
		t.Fatalf("a new masker was refused: %v", err)
	}
	r.clock.Advance(time.Second)
	if !r.Offer(search("garden chairs"), aisample.TriggerRandom) {
		t.Fatalf("the candidate was refused after the allow list changed: %+v", r.Stats())
	}
	if sample := r.await(t, 1)[0]; sample.Field.Name != "q" || sample.Excerpt != "garden chairs" {
		t.Fatalf("the replaced masker was not used: %+v", sample)
	}
}

func TestCandidateThatBreaksTheContractIsUnusable(t *testing.T) {
	broken := map[string]func(*Candidate){
		"unsupported method":     func(c *Candidate) { c.Method = "TRACE" },
		"route without a slash":  func(c *Candidate) { c.Route = "search" },
		"route with a query":     func(c *Candidate) { c.Route = "/search?q=1" },
		"empty route id":         func(c *Candidate) { c.RouteID = "" },
		"policy version space":   func(c *Candidate) { c.PolicyVersion = "rev 7" },
		"lower case reason":      func(c *Candidate) { c.Reason = "policy ok" },
		"unknown body kind":      func(c *Candidate) { c.BodyKind = "xml" },
		"negative body size":     func(c *Candidate) { c.BodyBytes = -1 },
		"reviewed name with tab": func(c *Candidate) { c.Params[0].Name = "q\t" },
	}
	for name, change := range broken {
		t.Run(name, func(t *testing.T) {
			r := build(t, settings(1_000_000, 0), nil)
			r.run(t)
			c := search("garden chairs")
			change(&c)
			accepted := r.Offer(c, aisample.TriggerRandom)
			stats := r.settle(t, func(s Stats) bool { return s.Unusable == 1 })
			if stats.Sent != 0 || r.sink.count() != 0 || stats.Offered != 1 {
				t.Fatalf("a broken candidate was sent (accepted=%v): %+v", accepted, stats)
			}
		})
	}
}

func TestWorstCaseSampleStillFitsTheEncodedLimit(t *testing.T) {
	names := make([]string, 0, 30)
	for i := 0; i < 30; i++ {
		names = append(names, strings.Repeat("n", 62)+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	r := build(t, settings(1_000_000, 0), func(cfg *Config) { cfg.Masker = masker(t, names...) })
	r.run(t)
	c := Candidate{
		RouteID: strings.Repeat("r", 64), PolicyVersion: strings.Repeat("v", 64), Method: "DELETE", Route: "/" + strings.Repeat("s", 255),
		BodyKind: "multipart", BodyBytes: 1 << 30, Action: "allow", WouldAction: "allow", Origin: "policy", Reason: "P" + strings.Repeat("X", 63),
	}
	for _, name := range names {
		c.Params = append(c.Params, Param{Name: name, Location: "query", Type: "string", Review: true, Purpose: strings.Repeat("\u00fe", 300), Value: strings.Repeat("<\u0001&>", 400)})
	}
	for i := 0; i < 6; i++ {
		c.Files = append(c.Files, File{Field: strings.Repeat("f", 63) + string(rune('a'+i)), Filename: "x.abcdefgh", DeclaredType: strings.Repeat("a", 41) + "/" + strings.Repeat("b", 61), Head: []byte("GIF89a"), Size: 1 << 40})
	}
	if !r.Offer(c, aisample.TriggerRandom) {
		t.Fatalf("the candidate was refused: %+v", r.Stats())
	}
	stats := r.settle(t, func(s Stats) bool { return s.Sent+s.Unusable == 1 })
	for _, sample := range r.sink.samples() {
		if err := sample.Validate(); err != nil {
			t.Fatalf("an invalid sample was sent: %v", err)
		}
		if size := len(encode(t, sample)); size > aisample.MaxEncoded {
			t.Fatalf("a sample of %d encoded bytes was sent, limit is %d", size, aisample.MaxEncoded)
		}
	}
	if stats.Sent+stats.Unusable != 1 {
		t.Fatalf("the worst case was neither sent nor counted: %+v", stats)
	}
}
