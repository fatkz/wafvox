//go:build unix

package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"wafcore/internal/imagecheck"
)

const helperMarker = "sandbox-test-helper"

const plantedMarker = "wafvox-planted-marker-88d1"

var extraHelper func(mode string) int

type helperReport struct {
	Env        []string
	Pid        int
	Pgid       int
	Cwd        string
	Files      [][2]uint64
	StderrNull bool
}

func TestMain(m *testing.M) {
	if len(os.Args) >= 3 && os.Args[1] == helperMarker {
		syscall.Exit(runHelper(os.Args[2], os.Args[3:]))
	}
	os.Exit(m.Run())
}

func runHelper(mode string, args []string) int {
	switch mode {
	case "child":
		return Child(os.Stdin, os.Stdout)
	case "report":
		if err := writeReport(args[0]); err != nil {
			return 90
		}
		return Child(os.Stdin, os.Stdout)
	case "sleep":
		leaf := exec.Command(os.Args[0], helperMarker, "leaf")
		leaf.Stdout = os.Stdout
		if err := leaf.Start(); err != nil {
			return 91
		}
		line := fmt.Sprintf("%d %d", os.Getpid(), leaf.Process.Pid)
		if err := writeFileAtomic(filepath.Join(args[0], "pids"), []byte(line)); err != nil {
			return 92
		}
		time.Sleep(time.Hour)
		return 0
	case "leaf":
		time.Sleep(time.Hour)
		return 0
	case "hold":
		pid := os.Getpid()
		alive := filepath.Join(args[0], fmt.Sprintf("alive-%d", pid))
		if err := os.WriteFile(alive, nil, 0o600); err != nil {
			return 93
		}
		living, err := filepath.Glob(filepath.Join(args[0], "alive-*"))
		if err != nil {
			return 94
		}
		if err := os.WriteFile(filepath.Join(args[0], fmt.Sprintf("count-%d", pid)), []byte(strconv.Itoa(len(living))), 0o600); err != nil {
			return 95
		}
		time.Sleep(150 * time.Millisecond)
		if err := os.Remove(alive); err != nil {
			return 96
		}
		os.Stdout.Write(encodeProblemAnswer(imagecheck.CodeFileDecodeFailed))
		return 0
	case "garbage":
		os.Stdout.Write(bytes.Repeat([]byte("garbage "), 128))
		return 0
	case "silent":
		return 0
	case "flood":
		chunk := make([]byte, 64<<10)
		for {
			if _, err := os.Stdout.Write(chunk); err != nil {
				return 0
			}
		}
	case "exit":
		os.Stdout.Write(encodeProblemAnswer(imagecheck.CodeFileDecodeFailed))
		return 9
	case "signal":
		syscall.Kill(os.Getpid(), syscall.SIGKILL)
		time.Sleep(time.Hour)
		return 0
	case "lie":
		return helperLie(args[0])
	case "alloc":
		head, ok := helperHead()
		if !ok || applyLimits(head.memory, head.cpu) != nil {
			return 97
		}
		want, _ := strconv.Atoi(args[0])
		var keep [][]byte
		for got := 0; got < want; got += 8 << 20 {
			block := make([]byte, 8<<20)
			for i := 0; i < len(block); i += 1024 {
				block[i] = 1
			}
			keep = append(keep, block)
		}
		runtime.KeepAlive(keep)
		os.Stdout.Write(encodeProblemAnswer(imagecheck.CodeFileDecodeFailed))
		return 0
	case "spin":
		head, ok := helperHead()
		if !ok || applyLimits(head.memory, head.cpu) != nil {
			return 97
		}
		counter := uint64(0)
		for {
			counter += uint64(len(os.Args))
			if counter == 0 {
				runtime.Gosched()
			}
		}
	case "open":
		head, ok := helperHead()
		if !ok || applyLimits(head.memory, head.cpu) != nil {
			return 97
		}
		code := imagecheck.CodeFileDecodeFailed
		if file, err := os.Open(os.Args[0]); err == nil {
			file.Close()
			code = imagecheck.CodeFileFormatUnsupported
		}
		if fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); err == nil {
			syscall.Close(fd)
			code = imagecheck.CodeFileFormatUnsupported
		}
		if r, w, err := os.Pipe(); err == nil {
			r.Close()
			w.Close()
			code = imagecheck.CodeFileFormatUnsupported
		}
		os.Stdout.Write(encodeProblemAnswer(code))
		return 0
	case "rlimits":
		head, ok := helperHead()
		if !ok || applyLimits(head.memory, head.cpu) != nil {
			return 97
		}
		code := imagecheck.CodeFileDecodeFailed
		expect := map[int]uint64{syscall.RLIMIT_CPU: head.cpu, syscall.RLIMIT_FSIZE: 0, syscall.RLIMIT_CORE: 0}
		for resource, want := range expect {
			var limit syscall.Rlimit
			if err := syscall.Getrlimit(resource, &limit); err != nil || uint64(limit.Cur) != want || uint64(limit.Max) != want {
				code = imagecheck.CodeFileFormatUnsupported
			}
		}
		var files syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &files); err != nil || files.Cur > 16 || files.Max > 16 {
			code = imagecheck.CodeFileFormatUnsupported
		}
		if runtime.GOOS == "linux" {
			var space syscall.Rlimit
			if err := syscall.Getrlimit(syscall.RLIMIT_AS, &space); err != nil || space.Cur != space.Max || uint64(space.Cur) < head.memory || uint64(space.Cur) > head.memory+(16<<30) {
				code = imagecheck.CodeFileFormatUnsupported
			}
		}
		os.Stdout.Write(encodeProblemAnswer(code))
		return 0
	}
	if extraHelper != nil {
		return extraHelper(mode)
	}
	return 99
}

func helperHead() (requestHead, bool) {
	buf := make([]byte, requestHeadSize)
	if _, err := io.ReadFull(os.Stdin, buf); err != nil {
		return requestHead{}, false
	}
	head, err := decodeRequestHead(buf)
	return head, err == nil
}

func helperLie(kind string) int {
	img := image.NewNRGBA(image.Rect(0, 0, 4, 4))
	for i := range img.Pix {
		img.Pix[i] = uint8(40 + i*3)
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, img); err != nil {
		return 80
	}
	data := encoded.Bytes()
	label, width, height := imagecheck.TypePNG, 4, 4
	zeroDigest := false
	claimed := -1
	switch kind {
	case "honest":
	case "digest":
		zeroDigest = true
	case "dims":
		width = 5
	case "label":
		label = imagecheck.TypeJPEG
	case "jpeg":
		var other bytes.Buffer
		if err := jpeg.Encode(&other, img, nil); err != nil {
			return 81
		}
		data, label = other.Bytes(), imagecheck.TypeJPEG
	case "trailing":
		data = append(data, 0)
	case "metadata":
		data = insertAfterIHDR(data, pngChunk("tEXt", []byte("Comment\x00hello")))
	case "short":
		claimed = len(data) + 10
	case "long":
		claimed = len(data) - 10
	case "nodata":
		data = nil
	case "code":
		os.Stdout.Write(encodeProblemAnswer("FILE_HACKED"))
		return 0
	case "extra":
		os.Stdout.Write(append(encodeProblemAnswer(imagecheck.CodeFileDecodeFailed), 'x'))
		return 0
	default:
		return 82
	}
	digest := sha256.Sum256(data)
	if zeroDigest {
		digest = [32]byte{}
	}
	if claimed < 0 {
		claimed = len(data)
	}
	os.Stdout.Write(encodeResultHead(label, width, height, digest, claimed))
	os.Stdout.Write(data)
	return 0
}

func writeFileAtomic(path string, content []byte) error {
	if err := os.WriteFile(path+".tmp", content, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func writeReport(dir string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	report := helperReport{Env: os.Environ(), Pid: os.Getpid(), Pgid: syscall.Getpgrp(), Cwd: cwd}
	if report.Env == nil {
		report.Env = []string{}
	}
	for fd := 3; fd < 256; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) == nil {
			report.Files = append(report.Files, [2]uint64{uint64(st.Dev), uint64(st.Ino)})
		}
	}
	var sink, null syscall.Stat_t
	if syscall.Fstat(2, &sink) == nil && syscall.Stat(os.DevNull, &null) == nil {
		report.StderrNull = sink.Mode&syscall.S_IFMT == syscall.S_IFCHR && sink.Rdev == null.Rdev
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "report.json"), encoded)
}

func pngChunk(kind string, payload []byte) []byte {
	out := make([]byte, 0, len(payload)+12)
	out = binary.BigEndian.AppendUint32(out, uint32(len(payload)))
	out = append(out, kind...)
	out = append(out, payload...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

func insertAfterIHDR(data, chunk []byte) []byte {
	out := append([]byte{}, data[:33]...)
	out = append(out, chunk...)
	return append(out, data[33:]...)
}

func testLimits() imagecheck.Limits {
	return imagecheck.Limits{MaxBytes: 1 << 20, MaxPixels: 1 << 16, MaxWidth: 256, MaxHeight: 256, Types: []string{imagecheck.TypeJPEG, imagecheck.TypePNG}}
}

func testImage(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(40 + 150*x/w), G: uint8(60 + 120*y/h), B: uint8(90 + 60*(x+y)/(w+h)), A: 255})
		}
	}
	return img
}

func testPNG(t testing.TB, w, h int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, testImage(w, h)); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func testJPEG(t testing.TB, w, h int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, testImage(w, h), &jpeg.Options{Quality: 92}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func helperRunner(t testing.TB, cfg Config, mode string, args ...string) *Runner {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	cfg.Command = append([]string{exe, helperMarker, mode}, args...)
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.MemoryBytes == 0 {
		cfg.MemoryBytes = 512 << 20
	}
	if cfg.CPUSeconds == 0 {
		cfg.CPUSeconds = 30
	}
	if cfg.Parallel == 0 {
		cfg.Parallel = 2
	}
	runner, err := New(cfg)
	if err != nil {
		t.Fatalf("new runner: %v", err)
	}
	if runner == nil {
		t.Fatal("new runner returned nil")
	}
	return runner
}

func requireProblem(t testing.TB, err error, code, class string) {
	t.Helper()
	var problem *imagecheck.Problem
	if !errors.As(err, &problem) {
		t.Fatalf("error %v is not a problem, want %s", err, code)
	}
	if problem.Code != code || problem.Class != class {
		t.Fatalf("problem %s (%s), want %s (%s)", problem.Code, problem.Class, code, class)
	}
}

func processGone(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	end := bytes.LastIndexByte(stat, ')')
	return end >= 0 && end+2 < len(stat) && stat[end+2] == 'Z'
}

func requireGone(t testing.TB, pids []int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for _, pid := range pids {
		for !processGone(pid) {
			if time.Now().After(deadline) {
				t.Fatalf("process %d is still alive", pid)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func awaitPids(t testing.TB, dir string, done <-chan struct{}) []int {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		content, err := os.ReadFile(filepath.Join(dir, "pids"))
		if err == nil {
			var pids []int
			for _, field := range strings.Fields(string(content)) {
				pid, err := strconv.Atoi(field)
				if err != nil || pid <= 1 {
					t.Fatalf("bad pid record %q", content)
				}
				pids = append(pids, pid)
			}
			if len(pids) != 2 {
				t.Fatalf("bad pid record %q", content)
			}
			return pids
		}
		select {
		case <-done:
			if _, err := os.Stat(filepath.Join(dir, "pids")); err != nil {
				t.Fatal("the call returned before a child recorded its process ids")
			}
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("no child recorded its process ids")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	valid := Config{Command: []string{exe, "imagework"}, Timeout: time.Second, MemoryBytes: 256 << 20, CPUSeconds: 5, Parallel: 2}
	if runner, err := New(valid); err != nil || runner == nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := map[string]func(*Config){
		"no command":        func(c *Config) { c.Command = nil },
		"empty program":     func(c *Config) { c.Command = []string{""} },
		"relative program":  func(c *Config) { c.Command = []string{"agent", "imagework"} },
		"zero timeout":      func(c *Config) { c.Timeout = 0 },
		"negative timeout":  func(c *Config) { c.Timeout = -time.Second },
		"tiny memory":       func(c *Config) { c.MemoryBytes = 1 << 20 },
		"zero cpu":          func(c *Config) { c.CPUSeconds = 0 },
		"zero parallel":     func(c *Config) { c.Parallel = 0 },
		"negative parallel": func(c *Config) { c.Parallel = -1 },
	}
	for name, mutate := range cases {
		cfg := valid
		mutate(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: invalid config accepted", name)
		}
	}
}

func TestSanitizeReturnsReencodedImage(t *testing.T) {
	runner := helperRunner(t, Config{}, "child")
	pngData := insertAfterIHDR(testPNG(t, 40, 24), pngChunk("tEXt", []byte("Comment\x00"+plantedMarker)))
	jpegData := testJPEG(t, 40, 24)
	cases := []struct {
		name, declared, kind string
		data                 []byte
	}{
		{"photo.png", "image/png", imagecheck.TypePNG, pngData},
		{"photo.jpg", "image/jpeg; charset=binary", imagecheck.TypeJPEG, jpegData},
	}
	for _, tc := range cases {
		result, err := runner.Sanitize(context.Background(), tc.name, tc.declared, tc.data, testLimits())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if result.Type != tc.kind || result.Width != 40 || result.Height != 24 {
			t.Fatalf("%s: result %s %dx%d", tc.name, result.Type, result.Width, result.Height)
		}
		sum := sha256.Sum256(result.Data)
		if len(result.Data) == 0 || result.Digest != hex.EncodeToString(sum[:]) {
			t.Fatalf("%s: digest %q does not match the returned data", tc.name, result.Digest)
		}
		if bytes.Contains(result.Data, []byte(plantedMarker)) {
			t.Fatalf("%s: planted marker survived", tc.name)
		}
		local, err := imagecheck.Inspect(tc.name, tc.declared, tc.data, testLimits())
		if err != nil {
			t.Fatalf("%s: in-process inspect: %v", tc.name, err)
		}
		if local.Digest != result.Digest {
			t.Fatalf("%s: child digest %s differs from the in-process digest %s", tc.name, result.Digest, local.Digest)
		}
	}
}

func TestSanitizePassesProblemsThrough(t *testing.T) {
	runner := helperRunner(t, Config{}, "child")
	pngData := testPNG(t, 16, 16)
	_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", append(append([]byte{}, pngData...), "<script>"...), testLimits())
	requireProblem(t, err, imagecheck.CodeFileTrailingData, imagecheck.ClassSecurity)
	_, err = runner.Sanitize(context.Background(), "photo.jpg", "image/jpeg", pngData, testLimits())
	requireProblem(t, err, imagecheck.CodeFileTypeMismatch, imagecheck.ClassValidation)
	_, err = runner.Sanitize(context.Background(), "photo.png", "image/png", []byte("<?php system($_GET[0]); ?>"), testLimits())
	requireProblem(t, err, imagecheck.CodeFileDisguised, imagecheck.ClassSecurity)
	_, err = runner.Sanitize(context.Background(), "photo.png.php", "image/png", pngData, testLimits())
	requireProblem(t, err, imagecheck.CodeFileNameInvalid, imagecheck.ClassValidation)
	_, err = runner.Sanitize(context.Background(), strings.Repeat("a", 100000)+".png", "image/png", pngData, testLimits())
	requireProblem(t, err, imagecheck.CodeFileNameInvalid, imagecheck.ClassValidation)
	_, err = runner.Sanitize(context.Background(), "photo.png", strings.Repeat("x", 100000), pngData, testLimits())
	requireProblem(t, err, imagecheck.CodeFileTypeNotAllowed, imagecheck.ClassValidation)
	_, err = runner.Sanitize(context.Background(), "photo.png", "image/png", pngData[:len(pngData)-9], testLimits())
	requireProblem(t, err, imagecheck.CodeFileDecodeFailed, imagecheck.ClassValidation)
	limits := testLimits()
	limits.MaxPixels = 255
	_, err = runner.Sanitize(context.Background(), "photo.png", "image/png", pngData, limits)
	requireProblem(t, err, imagecheck.CodeFilePixelsExceeded, imagecheck.ClassValidation)
}

func TestSanitizeRefusesWithoutStartingChild(t *testing.T) {
	dir := t.TempDir()
	runner := helperRunner(t, Config{}, "report", dir)
	_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", nil, testLimits())
	requireProblem(t, err, imagecheck.CodeFileEmpty, imagecheck.ClassValidation)
	limits := testLimits()
	limits.MaxBytes = 10
	_, err = runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), limits)
	requireProblem(t, err, imagecheck.CodeFileTooLarge, imagecheck.ClassValidation)
	limits = testLimits()
	limits.Types = nil
	_, err = runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), limits)
	var problem *imagecheck.Problem
	if err == nil || errors.As(err, &problem) {
		t.Fatalf("invalid limits gave %v, want a plain error", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = runner.Sanitize(cancelled, "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context gave %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "report.json")); err == nil {
		t.Fatal("a child was started for a request the parent can refuse on its own")
	}
}

func TestChildRunsIsolated(t *testing.T) {
	dir := t.TempDir()
	sentinel, err := os.Create(filepath.Join(dir, "sentinel"))
	if err != nil {
		t.Fatalf("create sentinel: %v", err)
	}
	defer sentinel.Close()
	var sentinelStat syscall.Stat_t
	if err := syscall.Fstat(int(sentinel.Fd()), &sentinelStat); err != nil {
		t.Fatalf("stat sentinel: %v", err)
	}
	t.Setenv("WAFVOX_SANDBOX_CANARY", "must-not-reach-the-child")
	runner := helperRunner(t, Config{}, "report", dir)
	result, err := runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	if err != nil || result.Width != 16 {
		t.Fatalf("sanitize: %+v %v", result.Width, err)
	}
	content, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var report helperReport
	if err := json.Unmarshal(content, &report); err != nil {
		t.Fatalf("parse report: %v", err)
	}
	if len(report.Env) != 0 {
		t.Errorf("child environment is %q, want empty", report.Env)
	}
	if report.Pid == os.Getpid() || report.Pid <= 1 {
		t.Errorf("child pid %d is not a separate process", report.Pid)
	}
	if report.Pgid != report.Pid || report.Pgid == syscall.Getpgrp() {
		t.Errorf("child process group %d (pid %d) is not its own group, parent group %d", report.Pgid, report.Pid, syscall.Getpgrp())
	}
	if report.Cwd != "/" {
		t.Errorf("child working directory is %q", report.Cwd)
	}
	if !report.StderrNull {
		t.Error("child stderr is not the null device")
	}
	for _, file := range report.Files {
		if file[0] == uint64(sentinelStat.Dev) && file[1] == uint64(sentinelStat.Ino) {
			t.Error("the child inherited a descriptor of the parent")
		}
	}
}

func TestSanitizeTimeoutKillsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	runner := helperRunner(t, Config{Timeout: 3 * time.Second}, "sleep", dir)
	started := time.Now()
	_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	elapsed := time.Since(started)
	requireProblem(t, err, imagecheck.CodeFileTimeout, imagecheck.ClassValidation)
	if elapsed < 3*time.Second || elapsed > 15*time.Second {
		t.Fatalf("timeout reported after %v", elapsed)
	}
	done := make(chan struct{})
	close(done)
	requireGone(t, awaitPids(t, dir, done))
}

func TestSanitizeCancelKillsChild(t *testing.T) {
	dir := t.TempDir()
	runner := helperRunner(t, Config{}, "sleep", dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		_, err = runner.Sanitize(ctx, "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	}()
	pids := awaitPids(t, dir, done)
	started := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("sanitize did not return after the context was cancelled")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled call returned %v", err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("cancel took %v", elapsed)
	}
	requireGone(t, pids)
}

func TestSanitizeWaitsForSlotWithinContext(t *testing.T) {
	dir := t.TempDir()
	runner := helperRunner(t, Config{Parallel: 1}, "sleep", dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.Sanitize(ctx, "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	}()
	pids := awaitPids(t, dir, done)
	if err := os.Remove(filepath.Join(dir, "pids")); err != nil {
		t.Fatalf("remove pid record: %v", err)
	}
	waiting, stop := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer stop()
	started := time.Now()
	_, err := runner.Sanitize(waiting, "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting call returned %v", err)
	}
	if elapsed := time.Since(started); elapsed < 250*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("waiting call returned after %v", elapsed)
	}
	if _, err := os.Stat(filepath.Join(dir, "pids")); err == nil {
		t.Fatal("a second child was started beyond the parallel bound")
	}
	cancel()
	<-done
	requireGone(t, pids)
}

func TestSanitizeMisbehavingChild(t *testing.T) {
	for _, mode := range []string{"garbage", "silent", "flood", "exit", "signal"} {
		runner := helperRunner(t, Config{}, mode)
		started := time.Now()
		_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
		if err == nil {
			t.Errorf("%s: answer accepted", mode)
			continue
		}
		requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
		if elapsed := time.Since(started); elapsed > 20*time.Second {
			t.Errorf("%s: failure reported after %v", mode, elapsed)
		}
	}
}

func TestSanitizeMissingProgramIsNotAFileProblem(t *testing.T) {
	runner, err := New(Config{Command: []string{filepath.Join(t.TempDir(), "missing-agent"), "imagework"}, Timeout: time.Second, MemoryBytes: 256 << 20, CPUSeconds: 5, Parallel: 1})
	if err != nil {
		t.Fatalf("new runner: %v", err)
	}
	_, err = runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	var problem *imagecheck.Problem
	if err == nil || errors.As(err, &problem) {
		t.Fatalf("missing program gave %v, want a plain error", err)
	}
}

func TestSanitizeDistrustsChildAnswer(t *testing.T) {
	input := testPNG(t, 16, 16)
	honest := helperRunner(t, Config{}, "lie", "honest")
	result, err := honest.Sanitize(context.Background(), "photo.png", "image/png", input, testLimits())
	if err != nil || result.Type != imagecheck.TypePNG || result.Width != 4 || result.Height != 4 {
		t.Fatalf("well formed answer refused: %+v %v", result, err)
	}
	tight := testLimits()
	tight.MaxWidth = 3
	_, err = honest.Sanitize(context.Background(), "photo.png", "image/png", input, tight)
	requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
	tight = testLimits()
	tight.MaxHeight = 3
	_, err = honest.Sanitize(context.Background(), "photo.png", "image/png", input, tight)
	requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
	tight = testLimits()
	tight.MaxPixels = 15
	_, err = honest.Sanitize(context.Background(), "photo.png", "image/png", input, tight)
	requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
	for _, kind := range []string{"digest", "dims", "label", "jpeg", "trailing", "metadata", "short", "long", "nodata", "code", "extra"} {
		runner := helperRunner(t, Config{}, "lie", kind)
		result, err := runner.Sanitize(context.Background(), "photo.png", "image/png", input, testLimits())
		if err == nil {
			t.Errorf("%s: answer accepted as %s %dx%d", kind, result.Type, result.Width, result.Height)
			continue
		}
		requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
	}
	onlyPNG := testLimits()
	onlyPNG.Types = []string{imagecheck.TypePNG}
	_, err = helperRunner(t, Config{}, "lie", "jpeg").Sanitize(context.Background(), "photo.png", "image/png", input, onlyPNG)
	requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
}

func TestSanitizeBoundsParallelChildren(t *testing.T) {
	dir := t.TempDir()
	const parallel, callers = 3, 12
	runner := helperRunner(t, Config{Parallel: parallel}, "hold", dir)
	input := testPNG(t, 16, 16)
	var wg sync.WaitGroup
	failures := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", input, testLimits())
			var problem *imagecheck.Problem
			if !errors.As(err, &problem) || problem.Code != imagecheck.CodeFileDecodeFailed {
				failures <- fmt.Errorf("caller got %v", err)
			}
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	counts, err := filepath.Glob(filepath.Join(dir, "count-*"))
	if err != nil || len(counts) != callers {
		t.Fatalf("%d children recorded a count, want %d (%v)", len(counts), callers, err)
	}
	highest := 0
	for _, path := range counts {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read count: %v", err)
		}
		seen, err := strconv.Atoi(string(content))
		if err != nil {
			t.Fatalf("bad count %q", content)
		}
		if seen > highest {
			highest = seen
		}
	}
	if highest > parallel {
		t.Fatalf("%d children were alive at once, bound is %d", highest, parallel)
	}
	if highest < 2 {
		t.Fatalf("children never overlapped, highest count %d", highest)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "alive-*")); len(left) != 0 {
		t.Fatalf("%d children still marked alive", len(left))
	}
}

func TestChildCannotOpenFilesOrSockets(t *testing.T) {
	runner := helperRunner(t, Config{}, "open")
	_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	requireProblem(t, err, imagecheck.CodeFileDecodeFailed, imagecheck.ClassValidation)
}

func TestChildAppliesResourceLimits(t *testing.T) {
	runner := helperRunner(t, Config{CPUSeconds: 7}, "rlimits")
	_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	requireProblem(t, err, imagecheck.CodeFileDecodeFailed, imagecheck.ClassValidation)
}

func TestSanitizeCPULimitStopsSpinningChild(t *testing.T) {
	runner := helperRunner(t, Config{CPUSeconds: 1, Timeout: 60 * time.Second}, "spin")
	started := time.Now()
	_, err := runner.Sanitize(context.Background(), "photo.png", "image/png", testPNG(t, 16, 16), testLimits())
	requireProblem(t, err, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation)
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Fatalf("spinning child stopped after %v", elapsed)
	}
}

func TestRequestHeadRoundTrip(t *testing.T) {
	head := requestHead{memory: 512 << 20, cpu: 9, limits: imagecheck.Limits{MaxBytes: 1234567, MaxPixels: 7654321, MaxWidth: 4096, MaxHeight: 2048, Types: []string{imagecheck.TypePNG}}, nameLen: 9, declaredLen: 10, dataLen: 4242}
	encoded := encodeRequestHead(head)
	if len(encoded) != requestHeadSize {
		t.Fatalf("head is %d bytes, want %d", len(encoded), requestHeadSize)
	}
	decoded, err := decodeRequestHead(encoded)
	if err != nil {
		t.Fatalf("decode head: %v", err)
	}
	if decoded.memory != head.memory || decoded.cpu != head.cpu || decoded.nameLen != 9 || decoded.declaredLen != 10 || decoded.dataLen != 4242 {
		t.Fatalf("decoded head %+v", decoded)
	}
	if decoded.limits.MaxBytes != 1234567 || decoded.limits.MaxPixels != 7654321 || decoded.limits.MaxWidth != 4096 || decoded.limits.MaxHeight != 2048 || len(decoded.limits.Types) != 1 || decoded.limits.Types[0] != imagecheck.TypePNG {
		t.Fatalf("decoded limits %+v", decoded.limits)
	}
	broken := append([]byte{}, encoded...)
	broken[0] ^= 0xff
	if _, err := decodeRequestHead(broken); err == nil {
		t.Fatal("head with a wrong magic accepted")
	}
	if _, err := decodeRequestHead(encoded[:requestHeadSize-1]); err == nil {
		t.Fatal("short head accepted")
	}
}

func TestDecodeAnswerIsStrict(t *testing.T) {
	data := testPNG(t, 4, 4)
	digest := sha256.Sum256(data)
	good := append(encodeResultHead(imagecheck.TypePNG, 4, 4, digest, len(data)), data...)
	parsed, err := decodeAnswer(good)
	if err != nil || parsed.problem != "" || parsed.kind != imagecheck.TypePNG || parsed.width != 4 || parsed.height != 4 || parsed.digest != digest || !bytes.Equal(parsed.data, data) {
		t.Fatalf("good result answer parsed as %+v %v", parsed, err)
	}
	problem, err := decodeAnswer(encodeProblemAnswer(imagecheck.CodeFileTrailingData))
	if err != nil || problem.problem != imagecheck.CodeFileTrailingData {
		t.Fatalf("good problem answer parsed as %+v %v", problem, err)
	}
	refused := map[string][]byte{
		"empty":            nil,
		"magic only":       good[:4],
		"wrong magic":      append([]byte("XXXX"), good[4:]...),
		"truncated head":   good[:20],
		"truncated data":   good[:len(good)-1],
		"extra data":       append(append([]byte{}, good...), 0),
		"unknown kind":     append(append([]byte{}, good[:4]...), append([]byte{7}, good[5:]...)...),
		"unknown type":     append(append([]byte{}, good[:5]...), append([]byte{9}, good[6:]...)...),
		"problem and more": append(encodeProblemAnswer(imagecheck.CodeFileEmpty), 1),
		"empty code":       encodeProblemAnswer(""),
	}
	for label, raw := range refused {
		if parsed, err := decodeAnswer(raw); err == nil {
			t.Errorf("%s parsed as %+v", label, parsed)
		}
	}
}

func TestOutputBoundCoversWorstCase(t *testing.T) {
	limits := imagecheck.Limits{MaxBytes: 1 << 20, MaxPixels: 64 * 64, MaxWidth: 64, MaxHeight: 64, Types: []string{imagecheck.TypeJPEG, imagecheck.TypePNG}}
	bound := outputBound(limits)
	noise := image.NewNRGBA64(image.Rect(0, 0, 64, 64))
	rand.New(rand.NewSource(7)).Read(noise.Pix)
	var deep bytes.Buffer
	if err := png.Encode(&deep, noise); err != nil {
		t.Fatalf("encode: %v", err)
	}
	flat := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	rand.New(rand.NewSource(8)).Read(flat.Pix)
	for i := 3; i < len(flat.Pix); i += 4 {
		flat.Pix[i] = 0xff
	}
	var lossy bytes.Buffer
	if err := jpeg.Encode(&lossy, flat, &jpeg.Options{Quality: 100}); err != nil {
		t.Fatalf("encode: %v", err)
	}
	if int64(deep.Len()) > bound || int64(lossy.Len()) > bound {
		t.Fatalf("bound %d is below real outputs of %d and %d bytes", bound, deep.Len(), lossy.Len())
	}
	if bound > 16*64*64+(1<<20) {
		t.Fatalf("bound %d is not derived from the pixel limit", bound)
	}
	single := imagecheck.Limits{MaxBytes: 1 << 20, MaxPixels: 1, MaxWidth: 1, MaxHeight: 1, Types: limits.Types}
	var dot bytes.Buffer
	if err := jpeg.Encode(&dot, image.NewNRGBA(image.Rect(0, 0, 1, 1)), nil); err != nil {
		t.Fatalf("encode: %v", err)
	}
	if int64(dot.Len()) > outputBound(single) {
		t.Fatalf("bound %d is below a one pixel jpeg of %d bytes", outputBound(single), dot.Len())
	}
	larger := limits
	larger.MaxPixels *= 4
	if outputBound(larger) <= bound {
		t.Fatal("bound does not grow with the pixel limit")
	}
}
