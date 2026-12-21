//go:build !linux && !darwin

package sandbox

import "errors"

func applyLimits(memory, cpu uint64) error {
	return errors.New("sandbox: resource limits are not available on this platform")
}
