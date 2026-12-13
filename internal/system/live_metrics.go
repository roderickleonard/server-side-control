package system

import (
	"bufio"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LiveSample is one point of the dashboard's live charts.
type LiveSample struct {
	At        int64   `json:"t"`           // unix milliseconds
	CPU       float64 `json:"cpu"`         // busy percent across all cores
	Mem       float64 `json:"mem"`         // used memory percent
	MemUsedMB uint64  `json:"mem_used_mb"` // used memory
	Load1     float64 `json:"load1"`
	NetRx     float64 `json:"rx"` // received bytes per second, all non-loopback interfaces
	NetTx     float64 `json:"tx"` // sent bytes per second
}

// liveReaders are the raw counters a LiveSampler turns into rates. They are
// replaceable so the sampler can be tested without /proc.
type liveReaders struct {
	cpu  func() (idle uint64, total uint64, ok bool)
	net  func() (rx uint64, tx uint64, ok bool)
	mem  func() (totalMB uint64, usedMB uint64)
	load func() (float64, float64, float64)
}

// LiveSampler keeps a short ring of LiveSamples taken at a fixed interval.
type LiveSampler struct {
	interval time.Duration
	capacity int
	readers  liveReaders

	startOnce sync.Once
	mu        sync.RWMutex
	samples   []LiveSample
	supported bool

	prevIdle, prevTotal uint64
	prevRx, prevTx      uint64
	prevAt              time.Time
	havePrevCPU         bool
	havePrevNet         bool
}

// NewLiveSampler returns a sampler for this platform. Start begins sampling.
func NewLiveSampler(interval time.Duration, capacity int) *LiveSampler {
	return newLiveSampler(interval, capacity, platformLiveReaders())
}

func newLiveSampler(interval time.Duration, capacity int, readers liveReaders) *LiveSampler {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if capacity <= 0 {
		capacity = 150
	}
	return &LiveSampler{interval: interval, capacity: capacity, readers: readers}
}

// Start begins background sampling once; later calls do nothing.
func (s *LiveSampler) Start() {
	s.startOnce.Do(func() {
		s.sample(time.Now())
		go func() {
			ticker := time.NewTicker(s.interval)
			defer ticker.Stop()
			for now := range ticker.C {
				s.sample(now)
			}
		}()
	})
}

// Interval is the time between two samples.
func (s *LiveSampler) Interval() time.Duration { return s.interval }

// Supported reports whether this platform provides CPU counters.
func (s *LiveSampler) Supported() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.supported
}

// Since returns the samples taken after the given unix millisecond time.
func (s *LiveSampler) Since(afterMillis int64) []LiveSample {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LiveSample, 0, len(s.samples))
	for _, sample := range s.samples {
		if sample.At > afterMillis {
			out = append(out, sample)
		}
	}
	return out
}

func (s *LiveSampler) sample(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	point := LiveSample{At: now.UnixMilli()}
	cpuReady := false
	if s.readers.cpu != nil {
		if idle, total, ok := s.readers.cpu(); ok {
			s.supported = true
			if s.havePrevCPU && total > s.prevTotal {
				deltaTotal := float64(total - s.prevTotal)
				deltaIdle := float64(0)
				if idle > s.prevIdle {
					deltaIdle = float64(idle - s.prevIdle)
				}
				point.CPU = clampPercent(100 * (deltaTotal - deltaIdle) / deltaTotal)
				cpuReady = true
			}
			s.prevIdle, s.prevTotal, s.havePrevCPU = idle, total, true
		}
	}
	if s.readers.net != nil {
		if rx, tx, ok := s.readers.net(); ok {
			if s.havePrevNet {
				seconds := now.Sub(s.prevAt).Seconds()
				if seconds > 0 && rx >= s.prevRx && tx >= s.prevTx {
					point.NetRx = float64(rx-s.prevRx) / seconds
					point.NetTx = float64(tx-s.prevTx) / seconds
				}
			}
			s.prevRx, s.prevTx, s.havePrevNet = rx, tx, true
		}
	}
	s.prevAt = now
	if s.readers.mem != nil {
		totalMB, usedMB := s.readers.mem()
		point.MemUsedMB = usedMB
		if totalMB > 0 {
			point.Mem = clampPercent(100 * float64(usedMB) / float64(totalMB))
		}
	}
	if s.readers.load != nil {
		point.Load1, _, _ = s.readers.load()
	}
	// The first reading only primes the counters: a rate needs two.
	if !cpuReady {
		return
	}
	s.samples = append(s.samples, point)
	if len(s.samples) > s.capacity {
		s.samples = append(s.samples[:0], s.samples[len(s.samples)-s.capacity:]...)
	}
}

func clampPercent(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}

// parseProcStatCPU reads the aggregate "cpu" line of /proc/stat and returns
// idle (idle + iowait) and total jiffies.
func parseProcStatCPU(data string) (uint64, uint64, bool) {
	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		var total, idle uint64
		// user nice system idle iowait irq softirq steal (guest columns are
		// already counted in user and nice, so they are left out).
		for index, field := range fields[1:] {
			if index >= 8 {
				break
			}
			value, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			total += value
			if index == 3 || index == 4 {
				idle += value
			}
		}
		return idle, total, total > 0
	}
	return 0, 0, false
}

// parseProcNetDev sums received and sent bytes of every interface in
// /proc/net/dev except loopback.
func parseProcNetDev(data string) (uint64, uint64, bool) {
	scanner := bufio.NewScanner(strings.NewReader(data))
	var rx, tx uint64
	found := false
	for scanner.Scan() {
		line := scanner.Text()
		name, counters, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || name == "lo" {
			continue
		}
		fields := strings.Fields(counters)
		if len(fields) < 9 {
			continue
		}
		received, errRx := strconv.ParseUint(fields[0], 10, 64)
		sent, errTx := strconv.ParseUint(fields[8], 10, 64)
		if errRx != nil || errTx != nil {
			continue
		}
		rx += received
		tx += sent
		found = true
	}
	return rx, tx, found
}
