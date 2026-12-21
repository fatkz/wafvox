package telemetry

import (
	"io"
	"os"
	"runtime"
	"strconv"
	"syscall"
)

func ProcessCPUSeconds() (float64, bool) {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		return 0, false
	}
	seconds := float64(usage.Utime.Sec) + float64(usage.Stime.Sec) + (float64(usage.Utime.Usec)+float64(usage.Stime.Usec))/1e6
	return seconds, true
}

func residentBytes() (uint64, bool) {
	if runtime.GOOS != "linux" {
		return 0, false
	}
	fd, err := syscall.Open("/proc/self/statm", syscall.O_RDONLY, 0)
	if err != nil {
		return 0, false
	}
	var buffer [128]byte
	n, err := syscall.Read(fd, buffer[:])
	syscall.Close(fd)
	if err != nil || n <= 0 {
		return 0, false
	}
	field, pages, seen := 0, uint64(0), false
	for _, c := range buffer[:n] {
		switch {
		case c == ' ' || c == '\n':
			if field == 1 && seen {
				return pages * uint64(os.Getpagesize()), true
			}
			field++
		case field == 1 && c >= '0' && c <= '9':
			pages, seen = pages*10+uint64(c-'0'), true
		case field == 1:
			return 0, false
		}
	}
	return 0, false
}

func WriteProcess(w io.Writer) {
	var buffer [96]byte
	if seconds, ok := ProcessCPUSeconds(); ok {
		line := append(buffer[:0], "process_cpu_seconds_total "...)
		line = strconv.AppendFloat(line, seconds, 'f', 6, 64)
		w.Write(append(line, '\n'))
	}
	if resident, ok := residentBytes(); ok {
		line := append(buffer[:0], "process_resident_memory_bytes "...)
		line = strconv.AppendUint(line, resident, 10)
		w.Write(append(line, '\n'))
	}
}
