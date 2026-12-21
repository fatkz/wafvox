package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"wafcore/internal/imagecheck"
)

const (
	memoryFloor     = 32 << 20
	memoryCeiling   = 1 << 40
	cpuCeiling      = 86400
	parallelCeiling = 4096
)

type Config struct {
	Command     []string
	Timeout     time.Duration
	MemoryBytes uint64
	CPUSeconds  uint64
	Parallel    int
}

type Runner struct {
	cfg   Config
	slots chan struct{}
}

func New(cfg Config) (*Runner, error) {
	if !supported {
		return nil, errors.New("sandbox: process isolation is not available on this platform")
	}
	if len(cfg.Command) == 0 || !filepath.IsAbs(cfg.Command[0]) {
		return nil, errors.New("sandbox: command must start with an absolute program path")
	}
	if cfg.Timeout <= 0 {
		return nil, errors.New("sandbox: timeout must be positive")
	}
	if cfg.MemoryBytes < memoryFloor || cfg.MemoryBytes > memoryCeiling {
		return nil, errors.New("sandbox: memory limit must be between 32 MiB and 1 TiB")
	}
	if cfg.CPUSeconds < 1 || cfg.CPUSeconds > cpuCeiling {
		return nil, errors.New("sandbox: cpu limit must be between 1 and 86400 seconds")
	}
	if cfg.Parallel < 1 || cfg.Parallel > parallelCeiling {
		return nil, errors.New("sandbox: parallelism must be between 1 and 4096")
	}
	cfg.Command = append([]string{}, cfg.Command...)
	return &Runner{cfg: cfg, slots: make(chan struct{}, cfg.Parallel)}, nil
}

func (r *Runner) Sanitize(ctx context.Context, filename, declaredType string, data []byte, limits imagecheck.Limits) (imagecheck.Result, error) {
	if err := limits.Validate(); err != nil {
		return imagecheck.Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return imagecheck.Result{}, err
	}
	if len(data) == 0 {
		return refuse(imagecheck.CodeFileEmpty)
	}
	if int64(len(data)) > limits.MaxBytes {
		return refuse(imagecheck.CodeFileTooLarge)
	}
	filename, declaredType = clip(filename), clip(declaredType)
	select {
	case r.slots <- struct{}{}:
	case <-ctx.Done():
		return imagecheck.Result{}, ctx.Err()
	}
	defer func() { <-r.slots }()
	if err := ctx.Err(); err != nil {
		return imagecheck.Result{}, err
	}
	head := encodeRequestHead(requestHead{memory: r.cfg.MemoryBytes, cpu: r.cfg.CPUSeconds, limits: limits, nameLen: len(filename), declaredLen: len(declaredType), dataLen: uint64(len(data))})
	head = append(head, filename...)
	head = append(head, declaredType...)
	ceiling := outputBound(limits)
	raw, timedOut, err := r.run(ctx, [][]byte{head, data}, answerHeadSize+ceiling)
	if err != nil {
		return imagecheck.Result{}, err
	}
	if timedOut {
		return refuse(imagecheck.CodeFileTimeout)
	}
	reply, err := decodeAnswer(raw)
	if err != nil {
		return refuse(imagecheck.CodeFileProcessingFailed)
	}
	if reply.problem != "" {
		class, known := imagecheck.Classify(reply.problem)
		if !known {
			return refuse(imagecheck.CodeFileProcessingFailed)
		}
		return imagecheck.Result{}, &imagecheck.Problem{Code: reply.problem, Class: class}
	}
	return confirm(reply, data, limits, ceiling)
}

func (r *Runner) run(ctx context.Context, request [][]byte, ceiling int64) ([]byte, bool, error) {
	cmd := exec.Command(r.cfg.Command[0])
	cmd.Args = r.cfg.Command
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = isolation()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, false, fmt.Errorf("sandbox: prepare child input: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, false, fmt.Errorf("sandbox: prepare child output: %w", err)
	}
	if err := cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		return nil, false, fmt.Errorf("sandbox: start child: %w", err)
	}
	var guard sync.Mutex
	reaped := false
	kill := func() {
		guard.Lock()
		defer guard.Unlock()
		if !reaped {
			killGroup(cmd.Process.Pid)
		}
	}
	deadline, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	stop := context.AfterFunc(deadline, func() {
		kill()
		stdout.Close()
	})
	defer stop()
	written := make(chan struct{})
	go func() {
		defer close(written)
		defer stdin.Close()
		for _, part := range request {
			if _, err := stdin.Write(part); err != nil {
				return
			}
		}
	}()
	raw, readErr := io.ReadAll(io.LimitReader(stdout, ceiling+1))
	oversized := int64(len(raw)) > ceiling
	if oversized {
		kill()
	}
	waitErr := cmd.Wait()
	guard.Lock()
	reaped = true
	guard.Unlock()
	<-written
	if waitErr == nil && readErr == nil && !oversized {
		return raw, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	return nil, deadline.Err() != nil, nil
}

func confirm(reply answer, input []byte, limits imagecheck.Limits, ceiling int64) (imagecheck.Result, error) {
	if reply.kind != inputType(input) || !allowed(limits, reply.kind) {
		return refuse(imagecheck.CodeFileProcessingFailed)
	}
	if reply.width < 1 || reply.height < 1 || reply.width > limits.MaxWidth || reply.height > limits.MaxHeight || int64(reply.width)*int64(reply.height) > limits.MaxPixels {
		return refuse(imagecheck.CodeFileProcessingFailed)
	}
	if len(reply.data) == 0 || int64(len(reply.data)) > ceiling {
		return refuse(imagecheck.CodeFileProcessingFailed)
	}
	header, err := imagecheck.Probe(reply.data)
	if err != nil || header.Type != reply.kind || header.Width != reply.width || header.Height != reply.height {
		return refuse(imagecheck.CodeFileProcessingFailed)
	}
	sum := sha256.Sum256(reply.data)
	if sum != reply.digest {
		return refuse(imagecheck.CodeFileProcessingFailed)
	}
	return imagecheck.Result{Type: reply.kind, Width: reply.width, Height: reply.height, Data: reply.data, Digest: hex.EncodeToString(sum[:])}, nil
}

func refuse(code string) (imagecheck.Result, error) {
	class, _ := imagecheck.Classify(code)
	return imagecheck.Result{}, &imagecheck.Problem{Code: code, Class: class}
}

func clip(text string) string {
	if len(text) > textCeiling {
		return text[:textCeiling]
	}
	return text
}

func allowed(limits imagecheck.Limits, kind string) bool {
	for _, candidate := range limits.Types {
		if candidate == kind {
			return true
		}
	}
	return false
}

func inputType(data []byte) string {
	if len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n" {
		return imagecheck.TypePNG
	}
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return imagecheck.TypeJPEG
	}
	return ""
}

func outputBound(limits imagecheck.Limits) int64 {
	return 8*limits.MaxPixels + 128*int64(limits.MaxWidth+limits.MaxHeight) + 65536
}
