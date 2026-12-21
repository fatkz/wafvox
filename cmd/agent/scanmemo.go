package main

import "errors"

func scanMemoSetting(getenv func(string) string) (bool, error) {
	switch getenv("AGENT_SCAN_MEMO") {
	case "", "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, errors.New("AGENT_SCAN_MEMO must be on or off")
}
