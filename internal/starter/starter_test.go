package starter

import (
	"reflect"
	"testing"

	"wafcore/internal/policy"
)

func TestStarterBundleDescribesSearchRoute(t *testing.T) {
	bundle, err := Bundle()
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Tenant != "demo" || bundle.Environment != "test" || bundle.Site.ID != "shop" {
		t.Fatalf("unexpected starter bundle: %+v", bundle)
	}
	modes := map[string]string{}
	for _, route := range bundle.Routes {
		modes[route.ID] = route.Mode
	}
	for _, id := range []string{"search-v1", "orders-create-v1", "contact-v1", "redirect-v1", "catalog-v1", "cookies-v1", "limited-v1"} {
		if modes[id] != "enforce" {
			t.Fatalf("%s is not in enforce mode: %q", id, modes[id])
		}
	}
	if modes["feedback-v1"] != "observe" {
		t.Fatalf("observe route is missing: %v", modes)
	}
	route := bundle.Routes[0]
	if route.ID != "search-v1" || route.Method != "GET" || route.Path != "/search" || route.Mode != "enforce" || route.AdditionalQuery != "reject" {
		t.Fatalf("unexpected route: %+v", route)
	}
	if route.Query[0].Name != "q" || !route.Query[0].Required || *route.Query[0].MaxLength != 100 || route.Query[1].Name != "page" || *route.Query[1].Maximum != 100 {
		t.Fatalf("unexpected parameters: %+v", route.Query)
	}
}

func TestStarterBundleDescribesUploadAndAccountRoutes(t *testing.T) {
	bundle, err := Bundle()
	if err != nil {
		t.Fatal(err)
	}
	order := []string{}
	routes := map[string]policy.Route{}
	for _, route := range bundle.Routes {
		order = append(order, route.ID)
		routes[route.ID] = route
	}
	if !reflect.DeepEqual(order, []string{"search-v1", "orders-create-v1", "contact-v1", "redirect-v1", "catalog-v1", "cookies-v1", "feedback-v1", "images-v1", "account-v1", "ws-echo-v1", "events-v1", "limited-v1", "writes-v1"}) {
		t.Fatalf("unexpected route list: %v", order)
	}
	images := routes["images-v1"]
	if images.Method != "POST" || images.Path != "/images" || images.Mode != "enforce" || images.AdditionalQuery != "reject" || len(images.Query) != 0 || images.Response != nil || images.Body == nil {
		t.Fatalf("unexpected upload route: %+v", images)
	}
	body := images.Body
	if body.Kind != policy.BodyMultipart || body.MaxBytes != 6<<20 || !body.Required || body.Additional != "reject" || len(body.Fields) != 1 || len(body.Files) != 1 {
		t.Fatalf("unexpected upload body: %+v", body)
	}
	title := body.Fields[0]
	if title.Name != "title" || title.Type != "string" || title.Required || title.Multi || title.MinLength == nil || *title.MinLength != 1 || title.MaxLength == nil || *title.MaxLength != 80 || !reflect.DeepEqual(title.Deny, []string{"html_tag", "control"}) {
		t.Fatalf("unexpected title field: %+v", title)
	}
	want := policy.File{Name: "image", Required: true, Types: []string{"image/jpeg", "image/png"}, MaxBytes: 5 << 20, MaxPixels: 16_000_000, MaxWidth: 8000, MaxHeight: 8000}
	if !reflect.DeepEqual(body.Files[0], want) {
		t.Fatalf("unexpected image file: %+v", body.Files[0])
	}
	if body.Upload == nil || *body.Upload != (policy.Upload{AsyncOverBytes: 1 << 20, JobTTLSeconds: 120}) {
		t.Fatalf("unexpected upload options: %+v", body.Upload)
	}
	account := routes["account-v1"]
	if account.Method != "GET" || account.Path != "/account" || account.Mode != "enforce" || account.AdditionalQuery != "reject" || len(account.Query) != 0 || account.Body != nil || account.Response == nil {
		t.Fatalf("unexpected account route: %+v", account)
	}
	reply := policy.Response{Fields: []string{"id", "name", "locale"}, Statuses: []int{200}, MaxBytes: 4096, Unchecked: policy.UncheckedHold}
	if !reflect.DeepEqual(*account.Response, reply) || !account.Response.Hold() || account.Response.Limit() != 4096 {
		t.Fatalf("unexpected account response policy: %+v", account.Response)
	}
}
