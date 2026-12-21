package engine

import (
	"reflect"
	"strings"
	"testing"

	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

func reviewSnapshot(t testing.TB) *Snapshot {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	short, long := 40, 400
	bundle.Routes = append(bundle.Routes,
		policy.Route{ID: "notes-v1", Method: "POST", Path: "/teams/{team}/notes", Mode: "enforce", AdditionalQuery: "reject",
			PathParams: []policy.Param{{Name: "team", Type: "string", Required: true, MaxLength: &short}},
			Query: []policy.Param{
				{Name: "topic", Type: "string", MaxLength: &short, Purpose: "Short topic label chosen by the author", Review: true},
				{Name: "page", Type: "integer"},
			},
			Body: &policy.Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "text", Type: "string", Required: true, MaxLength: &long, Purpose: "Free text note shown to team members", Review: true},
				{Name: "reference", Type: "string", MaxLength: &short},
				{Name: "pinned", Type: "boolean"},
			}}},
		policy.Route{ID: "remarks-v1", Method: "POST", Path: "/remarks", Mode: "observe", AdditionalQuery: "reject", Query: []policy.Param{},
			Body: &policy.Body{Kind: "form", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []policy.Param{
				{Name: "comment", Type: "string", MaxLength: &short, Purpose: "Visitor comment about the shop", Review: true},
				{Name: "rating", Type: "integer"},
			}}},
		policy.Route{ID: "scans-v1", Method: "POST", Path: "/scans", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
			Body: &policy.Body{Kind: policy.BodyMultipart, MaxBytes: 2 << 20, Required: true, Additional: "reject",
				Fields: []policy.Param{{Name: "caption", Type: "string", MaxLength: &short, Purpose: "Caption printed under the picture", Review: true}},
				Files:  []policy.File{{Name: "scan", Required: true, Types: []string{"image/png"}, MaxBytes: 1 << 20, MaxPixels: 1_000_000, MaxWidth: 1000, MaxHeight: 1000}}}},
	)
	snap, err := Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	return snap
}

func seen(view Reviewed, location, name string) (Seen, bool) {
	for _, item := range view.Params {
		if item.Location == location && item.Name == name {
			return item, true
		}
	}
	return Seen{}, false
}

func TestReviewFieldsListsOnlyFlaggedNames(t *testing.T) {
	snap := reviewSnapshot(t)
	want := []string{"caption", "comment", "message", "q", "text", "title", "topic"}
	if got := snap.ReviewFields(); !reflect.DeepEqual(got, want) {
		t.Fatalf("review fields = %v, want %v", got, want)
	}
	starterOnly := []string{"comment", "message", "q", "title"}
	if got := snapshot(t).ReviewFields(); !reflect.DeepEqual(got, starterOnly) {
		t.Fatalf("the starter policy offers %v, want %v", got, starterOnly)
	}
}

func TestReviewCarriesValuesOnlyForFlaggedFields(t *testing.T) {
	snap := reviewSnapshot(t)
	req := post("/teams/blue/notes", "application/json", `{"text":"meet at nine","reference":"REF-12345678","pinned":true}`)
	req.RawQuery = "topic=standup&page=2"
	d := snap.Decide(req)
	if d.Action != ActionAllow {
		t.Fatalf("setup: request was not allowed: %+v", d)
	}
	view, ok := snap.Review(req, d)
	if !ok {
		t.Fatal("no view for a matched route")
	}
	if view.Route != "/teams/{team}/notes" || view.BodyKind != "json" {
		t.Fatalf("route template or body kind missing: %+v", view)
	}
	want := map[string]Seen{
		"path.team":      {Name: "team", Location: "path", Type: "string", Size: 4},
		"query.topic":    {Name: "topic", Location: "query", Type: "string", Purpose: "Short topic label chosen by the author", Value: "standup", Size: 7, Review: true},
		"query.page":     {Name: "page", Location: "query", Type: "integer", Size: 1},
		"body.text":      {Name: "text", Location: "body", Type: "string", Purpose: "Free text note shown to team members", Value: "meet at nine", Size: 12, Review: true},
		"body.reference": {Name: "reference", Location: "body", Type: "string", Size: 12},
		"body.pinned":    {Name: "pinned", Location: "body", Type: "boolean"},
	}
	if len(view.Params) != len(want) {
		t.Fatalf("want %d parameters, got %+v", len(want), view.Params)
	}
	for key, expected := range want {
		location, name, _ := strings.Cut(key, ".")
		got, found := seen(view, location, name)
		if !found || got != expected {
			t.Errorf("%s = %+v (found %v), want %+v", key, got, found, expected)
		}
	}
}

func TestReviewOfARefusedFormKeepsTheOffendingValue(t *testing.T) {
	snap := reviewSnapshot(t)
	long := strings.Repeat("a", 60)
	req := post("/remarks", "application/x-www-form-urlencoded", "comment="+long+"&rating=5&comment=second")
	d := snap.Decide(req)
	if d.Action != ActionAllow || d.WouldAction != ActionBlock || d.Field != "body.comment" {
		t.Fatalf("setup: want an observed validation finding on body.comment, got %+v", d)
	}
	view, ok := snap.Review(req, d)
	if !ok {
		t.Fatal("no view")
	}
	got, found := seen(view, "body", "comment")
	if !found || got.Value != long || got.Size != 60 || !got.Review {
		t.Fatalf("first value of the reviewed field missing: %+v", got)
	}
	if rating, found := seen(view, "body", "rating"); !found || rating.Value != "" || rating.Size != 1 || rating.Repeated {
		t.Fatalf("an unflagged field must carry its size only: %+v", rating)
	}
	if !got.Repeated {
		t.Fatalf("a field that arrived twice must say so: %+v", got)
	}
}

func TestReviewIgnoresUndeclaredNamesAndUnknownRoutes(t *testing.T) {
	snap := reviewSnapshot(t)
	req := post("/remarks", "application/x-www-form-urlencoded", "comment=fine&debug=1")
	d := snap.Decide(req)
	view, ok := snap.Review(req, d)
	if !ok {
		t.Fatal("no view")
	}
	if _, found := seen(view, "body", "debug"); found || len(view.Params) != 1 {
		t.Fatalf("an undeclared name reached the view: %+v", view.Params)
	}
	stray := request("GET", "/nowhere", "")
	if _, ok := snap.Review(stray, snap.Decide(stray)); ok {
		t.Fatal("an unmatched request produced a view")
	}
}

func TestReviewOfAnUploadExposesOnlyTheFirstBytesOfAFile(t *testing.T) {
	snap := reviewSnapshot(t)
	data := "\x89PNG\r\n\x1a\n" + strings.Repeat("Z", 4000)
	body := textPart("caption", "Harbour at dawn") + filePart("scan", "harbour.png", "image/png", data) + closing
	req := upload("/scans", body)
	d := snap.Decide(req)
	if d.Action != ActionAllow || d.Upload == nil {
		t.Fatalf("setup: upload was not allowed: %+v", d)
	}
	req.Body = []byte("replaced by the gateway after the files were rebuilt")
	view, ok := snap.Review(req, d)
	if !ok {
		t.Fatal("no view")
	}
	if got, found := seen(view, "body", "caption"); !found || got.Value != "Harbour at dawn" {
		t.Fatalf("caption missing: %+v", view.Params)
	}
	if len(view.Files) != 1 {
		t.Fatalf("want one file, got %+v", view.Files)
	}
	file := view.Files[0]
	if file.Field != "scan" || file.Filename != "harbour.png" || file.Type != "image/png" || file.Size != int64(len(data)) {
		t.Fatalf("file facts wrong: %+v", file)
	}
	if len(file.Head) != ReviewHeadBytes || cap(file.Head) != ReviewHeadBytes || string(file.Head) != data[:ReviewHeadBytes] {
		t.Fatalf("the view must expose exactly the first %d bytes, got len %d cap %d", ReviewHeadBytes, len(file.Head), cap(file.Head))
	}
}

func TestReviewOfARefusedUploadParsesSmallBodiesOnly(t *testing.T) {
	snap := reviewSnapshot(t)
	caption := strings.Repeat("c", 50)
	small := upload("/scans", textPart("caption", caption)+filePart("scan", "a.png", "image/png", "\x89PNG\r\n\x1a\nrest")+closing)
	d := snap.Decide(small)
	if d.Action != ActionBlock || d.Field != "body.caption" || d.Upload != nil {
		t.Fatalf("setup: want a refusal on body.caption, got %+v", d)
	}
	view, ok := snap.Review(small, d)
	if !ok {
		t.Fatal("no view")
	}
	if got, found := seen(view, "body", "caption"); !found || got.Value != caption {
		t.Fatalf("caption of a small refused upload missing: %+v", view.Params)
	}
	if len(view.Files) != 1 || view.Files[0].Size != int64(len("\x89PNG\r\n\x1a\nrest")) {
		t.Fatalf("file facts of a small refused upload missing: %+v", view.Files)
	}
	filler := strings.Repeat("Q", reviewParseLimit)
	large := upload("/scans", textPart("caption", caption)+filePart("scan", "a.png", "image/png", "\x89PNG\r\n\x1a\n"+filler)+closing)
	d = snap.Decide(large)
	if d.Action != ActionBlock || d.Upload != nil {
		t.Fatalf("setup: want a refusal, got %+v", d)
	}
	view, ok = snap.Review(large, d)
	if !ok || len(view.Params) != 0 || len(view.Files) != 0 {
		t.Fatalf("a large refused upload must not be parsed again for review: ok=%v %+v", ok, view)
	}
}

func TestReviewListsFieldsInPolicyOrderWhateverTheClientSends(t *testing.T) {
	snap := reviewSnapshot(t)
	order := func(view Reviewed) []string {
		out := []string{}
		for _, item := range view.Params {
			out = append(out, item.Location+"."+item.Name)
		}
		return out
	}
	notes := post("/teams/blue/notes", "application/json", `{"pinned":true,"reference":"REF-12345678","text":"meet at nine"}`)
	notes.RawQuery = "page=2&topic=standup"
	view, ok := snap.Review(notes, snap.Decide(notes))
	if want := []string{"path.team", "query.topic", "query.page", "body.text", "body.reference", "body.pinned"}; !ok || !reflect.DeepEqual(order(view), want) {
		t.Fatalf("order %v, want %v", order(view), want)
	}
	for _, body := range []string{"comment=fine&rating=5", "rating=5&comment=fine"} {
		remarks := post("/remarks", "application/x-www-form-urlencoded", body)
		view, ok := snap.Review(remarks, snap.Decide(remarks))
		if want := []string{"body.comment", "body.rating"}; !ok || !reflect.DeepEqual(order(view), want) {
			t.Fatalf("%s: order %v, want %v", body, order(view), want)
		}
		if got, _ := seen(view, "body", "comment"); got.Value != "fine" || !got.Review {
			t.Fatalf("%s: reordering lost the value: %+v", body, got)
		}
	}
	partial := post("/teams/blue/notes", "application/json", `{"reference":"REF-12345678"}`)
	partial.RawQuery = "page=2"
	view, ok = snap.Review(partial, snap.Decide(partial))
	if want := []string{"path.team", "query.page", "body.reference"}; !ok || !reflect.DeepEqual(order(view), want) {
		t.Fatalf("order %v, want %v", order(view), want)
	}
}
