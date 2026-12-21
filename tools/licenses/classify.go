package main

import "strings"

type rule struct {
	id      string
	needles []string
}

var restrictive = []rule{
	{"AGPL-3.0", []string{"GNU AFFERO GENERAL PUBLIC LICENSE"}},
	{"SSPL-1.0", []string{"Server Side Public License"}},
	{"BUSL-1.1", []string{"Business Source License"}},
	{"Elastic-2.0", []string{"Elastic License"}},
	{"RSAL", []string{"Redis Source Available License"}},
	{"Commons-Clause", []string{"Commons Clause"}},
	{"LGPL", []string{"GNU LESSER GENERAL PUBLIC LICENSE"}},
	{"GPL", []string{"GNU GENERAL PUBLIC LICENSE"}},
}

var permissive = []rule{
	{"Apache-2.0", []string{"Apache License", "Version 2.0"}},
	{"MPL-2.0", []string{"Mozilla Public License", "2.0"}},
	{"BSD-3-Clause", []string{"Redistribution and use in source and binary forms", "Neither the name"}},
	{"BSD-3-Clause", []string{"Redistribution and use in source and binary forms", "may be used to endorse or promote"}},
	{"BSD-2-Clause", []string{"Redistribution and use in source and binary forms"}},
	{"MIT", []string{"Permission is hereby granted, free of charge"}},
	{"ISC", []string{"Permission to use, copy, modify, and/or distribute this software"}},
	{"ISC", []string{"Permission to use, copy, modify, and distribute this software"}},
	{"Unlicense", []string{"This is free and unencumbered software released into the public domain"}},
	{"CC0-1.0", []string{"CC0 1.0 Universal"}},
}

func normalize(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

func matches(text string, r rule) bool {
	for _, needle := range r.needles {
		if !strings.Contains(text, needle) {
			return false
		}
	}
	return true
}

func Classify(text string) string {
	flat := normalize(text)
	for _, r := range restrictive {
		if matches(flat, r) {
			return r.id
		}
	}
	for _, r := range permissive {
		if matches(flat, r) {
			return r.id
		}
	}
	return "UNKNOWN"
}
