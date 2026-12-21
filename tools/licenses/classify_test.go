package main

import "testing"

func TestClassifyKnownLicenses(t *testing.T) {
	cases := map[string]string{
		"Apache License\n   Version 2.0, January 2004":                                               "Apache-2.0",
		"MIT License\n\nPermission is hereby granted, free of charge, to any person":                 "MIT",
		"Redistribution and use in source and binary forms, with or without\nmodification":           "BSD-2-Clause",
		"Redistribution and use in source and binary forms ... Neither the name of Google":           "BSD-3-Clause",
		"Permission to use, copy, modify, and/or distribute this software for any purpose":           "ISC",
		"Mozilla Public License Version 2.0":                                                         "MPL-2.0",
		"GNU AFFERO GENERAL PUBLIC LICENSE Version 3":                                                "AGPL-3.0",
		"GNU GENERAL PUBLIC LICENSE Version 3":                                                       "GPL",
		"GNU LESSER GENERAL PUBLIC LICENSE":                                                          "LGPL",
		"Server Side Public License VERSION 1":                                                       "SSPL-1.0",
		"Business Source License 1.1":                                                                "BUSL-1.1",
		"a completely unknown text":                                                                  "UNKNOWN",
		"Apache License Version 2.0 ... \"Commons Clause\" License Condition v1.0":                   "Commons-Clause",
		"Permission is hereby granted, free of charge ... subject to the GNU GENERAL PUBLIC LICENSE": "GPL",
	}
	for text, want := range cases {
		if got := Classify(text); got != want {
			t.Errorf("for %q expected %s but found %s", text, want, got)
		}
	}
}
