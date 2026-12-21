package policy

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestLearningIsAnOptionalSiteFieldOfTheSignedBundle(t *testing.T) {
	public, private := keys(t)
	plain, err := Sign(private, sample())
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(plain, public, scope)
	if err != nil || opened.Site.Learning {
		t.Fatalf("a bundle without the field must open with learning off: %v %+v", err, opened)
	}
	encoded, err := json.Marshal(sample())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "learning") {
		t.Fatalf("a bundle with learning off must keep the shape that agents before this version accept: %s", encoded)
	}
	learning := sample()
	learning.Site.Learning = true
	data, err := Sign(private, learning)
	if err != nil {
		t.Fatal(err)
	}
	opened, err = Open(data, public, scope)
	if err != nil || !opened.Site.Learning {
		t.Fatalf("a bundle with learning on did not open with it: %v", err)
	}
	var envelope Envelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	forged := sample()
	forged.Site.Learning = false
	payload, _ := json.Marshal(forged)
	envelope.Payload = base64.StdEncoding.EncodeToString(payload)
	tampered, _ := json.Marshal(envelope)
	if _, err := Open(tampered, public, scope); err == nil {
		t.Fatal("learning was switched off in a signed bundle without breaking the signature")
	}
}

func TestOnlyALearningBundleMayHaveNoRoutes(t *testing.T) {
	empty := sample()
	empty.Routes = nil
	if err := empty.Validate(); err == nil {
		t.Fatal("a bundle without routes and without learning was accepted")
	}
	empty.Site.Learning = true
	if err := empty.Validate(); err != nil {
		t.Fatalf("a new site must be able to publish learning before it has a route: %v", err)
	}
}
