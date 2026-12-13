package system

import (
	"testing"
	"time"
)

func TestParseProcStatCPU(t *testing.T) {
	data := "cpu  100 5 50 800 20 0 5 0 0 0\ncpu0 50 2 25 400 10 0 2 0 0 0\nintr 1 2 3\n"
	idle, total, ok := parseProcStatCPU(data)
	if !ok || idle != 820 || total != 980 {
		t.Fatalf("got idle=%d total=%d ok=%v", idle, total, ok)
	}
	if _, _, ok := parseProcStatCPU("intr 1 2\n"); ok {
		t.Fatal("missing cpu line accepted")
	}
	if _, _, ok := parseProcStatCPU("cpu a b c d e\n"); ok {
		t.Fatal("malformed cpu line accepted")
	}
}

func TestParseProcNetDev(t *testing.T) {
	data := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 5000      10    0    0    0     0          0         0     5000      10    0    0    0     0       0          0
  eth0: 1000      10    0    0    0     0          0         0     2000      20    0    0    0     0       0          0
 wg0:   300        3    0    0    0     0          0         0      400       4    0    0    0     0       0          0
`
	rx, tx, ok := parseProcNetDev(data)
	if !ok || rx != 1300 || tx != 2400 {
		t.Fatalf("got rx=%d tx=%d ok=%v", rx, tx, ok)
	}
	if _, _, ok := parseProcNetDev("no interfaces\n"); ok {
		t.Fatal("empty input accepted")
	}
}

func TestLiveSamplerRatesAndRing(t *testing.T) {
	var idle, total, rx, tx uint64 = 0, 0, 0, 0
	sampler := newLiveSampler(time.Second, 3, liveReaders{
		cpu:  func() (uint64, uint64, bool) { return idle, total, true },
		net:  func() (uint64, uint64, bool) { return rx, tx, true },
		mem:  func() (uint64, uint64) { return 1000, 250 },
		load: func() (float64, float64, float64) { return 0.5, 0, 0 },
	})
	start := time.Unix(1000, 0)

	sampler.sample(start)
	if got := sampler.Since(0); len(got) != 0 {
		t.Fatalf("first reading should only prime counters, got %d samples", len(got))
	}
	if !sampler.Supported() {
		t.Fatal("sampler with cpu counters should be supported")
	}

	// 100 jiffies pass, 25 of them idle: 75% busy. 2 s pass with 4000/2000 bytes.
	idle, total, rx, tx = 25, 100, 4000, 2000
	sampler.sample(start.Add(2 * time.Second))
	got := sampler.Since(0)
	if len(got) != 1 {
		t.Fatalf("got %d samples, want 1", len(got))
	}
	point := got[0]
	if point.CPU != 75 || point.Mem != 25 || point.MemUsedMB != 250 || point.NetRx != 2000 || point.NetTx != 1000 || point.Load1 != 0.5 {
		t.Fatalf("unexpected sample %+v", point)
	}

	for i := 3; i <= 6; i++ {
		idle, total = idle+10, total+20
		sampler.sample(start.Add(time.Duration(i) * time.Second))
	}
	all := sampler.Since(0)
	if len(all) != 3 {
		t.Fatalf("ring kept %d samples, want 3", len(all))
	}
	if newer := sampler.Since(all[1].At); len(newer) != 1 || newer[0].At != all[2].At {
		t.Fatalf("Since returned %+v", newer)
	}
}

func TestLiveSamplerUnsupported(t *testing.T) {
	sampler := newLiveSampler(time.Second, 3, liveReaders{})
	sampler.sample(time.Now())
	sampler.sample(time.Now().Add(time.Second))
	if sampler.Supported() || len(sampler.Since(0)) != 0 {
		t.Fatal("sampler without counters should be unsupported and empty")
	}
}
