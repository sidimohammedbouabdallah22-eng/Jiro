package gateway

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func feedbackProcessUsage() (cpu float64, rss uint64) {
	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) == nil {
		cpu = float64(usage.Utime.Nano()+usage.Stime.Nano()) / 1e9
	}
	data, err := os.ReadFile("/proc/self/statm")
	if err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 2 {
			pages, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				rss = pages * uint64(os.Getpagesize())
			}
		}
	}
	return cpu, rss
}
