package policies_test

import (
	"encoding/json"
	"os"
)

var samples = func() map[string]string {
	raw, err := os.ReadFile("testdata/unicode_samples.json")
	if err != nil {
		panic(err)
	}
	out := map[string]string{}
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return out
}()
