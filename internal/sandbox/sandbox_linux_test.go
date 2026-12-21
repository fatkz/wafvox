//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"wafcore/internal/imagecheck"
)

func TestSanitizeMemoryLimitKillsAllocatingChild(t *testing.T) {
	input := testPNG(t, 16, 16)
	generous := helperRunner(t, Config{MemoryBytes: 1 << 30}, "alloc", strconv.Itoa(96<<20))
	_, err := generous.Sanitize(context.Background(), "photo.png", "image/png", input, testLimits())
	requireProblem(t, err, imagecheck.CodeFileDecodeFailed, imagecheck.ClassValidation)
	tight := helperRunner(t, Config{MemoryBytes: 128 << 20}, "alloc", strconv.Itoa(768<<20))
	started := time.Now()
	_, err = tight.Sanitize(context.Background(), "photo.png", "image/png", input, testLimits())
	requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
	if elapsed := time.Since(started); elapsed > 20*time.Second {
		t.Fatalf("allocating child stopped after %v", elapsed)
	}
}

func TestSanitizeMemoryLimitStopsLargeDecode(t *testing.T) {
	var encoded bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := encoder.Encode(&encoded, image.NewNRGBA(image.Rect(0, 0, 4096, 4096))); err != nil {
		t.Fatalf("encode: %v", err)
	}
	limits := imagecheck.Limits{MaxBytes: 8 << 20, MaxPixels: 4096 * 4096, MaxWidth: 4096, MaxHeight: 4096, Types: []string{imagecheck.TypePNG}}
	roomy := helperRunner(t, Config{MemoryBytes: 512 << 20}, "child")
	result, err := roomy.Sanitize(context.Background(), "large.png", "image/png", encoded.Bytes(), limits)
	if err != nil || result.Width != 4096 || result.Height != 4096 {
		t.Fatalf("large image with enough memory: %dx%d %v", result.Width, result.Height, err)
	}
	tight := helperRunner(t, Config{MemoryBytes: 40 << 20}, "child")
	_, err = tight.Sanitize(context.Background(), "large.png", "image/png", encoded.Bytes(), limits)
	requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
}

func init() {
	extraHelper = func(mode string) int {
		if mode != "privileges" {
			return 99
		}
		head, ok := helperHead()
		if !ok || applyLimits(head.memory, head.cpu) != nil {
			return 97
		}
		code := imagecheck.CodeFileDecodeFailed
		if locked, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, 39, 0, 0); errno != 0 || locked != 1 {
			code = imagecheck.CodeFileFormatUnsupported
		}
		if dumpable, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, 3, 0, 0); errno != 0 || dumpable != 0 {
			code = imagecheck.CodeFileFormatUnsupported
		}
		os.Stdout.Write(encodeProblemAnswer(code))
		return 0
	}
}

func TestChildCannotGainPrivilegesOrBeTraced(t *testing.T) {
	runner := helperRunner(t, Config{}, "privileges")
	_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	requireProblem(t, err, imagecheck.CodeFileDecodeFailed, imagecheck.ClassValidation)
}
