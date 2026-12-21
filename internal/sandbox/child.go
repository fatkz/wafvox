package sandbox

import (
	"encoding/hex"
	"errors"
	"io"
	"runtime"
	"runtime/debug"
	"time"

	"wafcore/internal/imagecheck"
)

const (
	childThreads = 2
	exitAnswered = 0
	exitProtocol = 3
	exitLimits   = 4
	exitInternal = 5
)

func Child(in io.Reader, out io.Writer) int {
	runtime.GOMAXPROCS(min(runtime.GOMAXPROCS(0), childThreads))
	time.Sleep(time.Nanosecond)
	raw := make([]byte, requestHeadSize)
	if _, err := io.ReadFull(in, raw); err != nil {
		return exitProtocol
	}
	head, err := decodeRequestHead(raw)
	if err != nil {
		return exitProtocol
	}
	if err := applyLimits(head.memory, head.cpu); err != nil {
		return exitLimits
	}
	debug.SetMemoryLimit(int64(head.memory - head.memory/4))
	names := make([]byte, head.nameLen+head.declaredLen)
	if _, err := io.ReadFull(in, names); err != nil {
		return exitProtocol
	}
	if head.dataLen > uint64(head.limits.MaxBytes) {
		return reply(out, encodeProblemAnswer(imagecheck.CodeFileTooLarge))
	}
	data := make([]byte, head.dataLen)
	if _, err := io.ReadFull(in, data); err != nil {
		return exitProtocol
	}
	result, err := imagecheck.Inspect(string(names[:head.nameLen]), string(names[head.nameLen:]), data, head.limits)
	var problem *imagecheck.Problem
	if errors.As(err, &problem) {
		return reply(out, encodeProblemAnswer(problem.Code))
	}
	if err != nil {
		return exitInternal
	}
	var digest [32]byte
	if n, err := hex.Decode(digest[:], []byte(result.Digest)); err != nil || n != len(digest) {
		return exitInternal
	}
	return reply(out, encodeResultHead(result.Type, result.Width, result.Height, digest, len(result.Data)), result.Data)
}

func reply(out io.Writer, parts ...[]byte) int {
	for _, part := range parts {
		if _, err := out.Write(part); err != nil {
			return exitProtocol
		}
	}
	return exitAnswered
}
