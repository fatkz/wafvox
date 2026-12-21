package secretfile

import (
	"errors"
	"os"
	"strings"
)

func Read(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("secret file could not be read")
	}
	value := strings.TrimRight(string(data), "\r\n")
	if value == "" {
		return "", errors.New("secret file is empty")
	}
	return value, nil
}
