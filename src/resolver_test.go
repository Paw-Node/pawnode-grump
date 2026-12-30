package main

import (
	"context"
	"fmt"
	"maps"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// useTargets sets up a scan of 192.0.2.0/24 for one test. Hosts in up answer
// after the given delay, everything else is absent. Redis is unreachable. It
// returns the hosts that were probed and the most probes seen at once.
func useTargets(t *testing.T, up map[string]time.Duration) (probed func() map[string]int, peak func() int) {
	t.Helper()
	prevConfig, prevTargets, prevProbe, prevRedis := config, targetIPs, probe, redisClient
	config = Config{TargetCIDR: "192.0.2.0/24"}
	redisClient = redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1})
	var err error
	if targetIPs, err = generateTargetIPs(config.TargetCIDR); err != nil {
		t.Fatal(err)
	}

	var (
		mu          sync.Mutex
		seen        = map[string]int{}
		active, max int
	)
	t.Cleanup(func() {
		mu.Lock()
		for active > 0 { // findTarget does not wait for all
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
		}
		mu.Unlock()
		config, targetIPs, probe, redisClient = prevConfig, prevTargets, prevProbe, prevRedis
		knownHosts.ips = nil
	})
	probe = func(ip net.IP, port int, timeout time.Duration) bool {
		mu.Lock()
		seen[ip.String()]++
		active++
		if active > max {
			max = active
		}
		mu.Unlock()
		delay, ok := up[ip.String()]
		if !ok {
			delay = 20 * time.Millisecond
		}
		time.Sleep(delay)
		mu.Lock()
		active--
		mu.Unlock()
		return ok
	}
	return func() map[string]int {
			mu.Lock()
			defer mu.Unlock()
			return maps.Clone(seen)
		}, func() int {
			mu.Lock()
			defer mu.Unlock()
			return max
		}
}

// Of several hosts that serve a port the lowest address wins, whichever answers
// first. Otherwise a port would change backends depending on timing.
func TestFindTargetPicksLowestAddress(t *testing.T) {
	for _, delay := range []struct{ low, high time.Duration }{
		{60 * time.Millisecond, 20 * time.Millisecond},
		{20 * time.Millisecond, 60 * time.Millisecond},
	} {
		probed, peak := useTargets(t, map[string]time.Duration{
			"192.0.2.9":   delay.low,
			"192.0.2.12":  delay.high,
			"192.0.2.200": 0,
		})
		if got := findTarget(25565, targetIPs, probesAtOnce); got != "192.0.2.9" {
			t.Errorf("answers after %v: got %q, want 192.0.2.9", delay, got)
		}
		if peak() > probesAtOnce {
			t.Errorf("%d probes at once, want at most %d", peak(), probesAtOnce)
		}
		if _, ok := probed()["192.0.2.200"]; ok {
			t.Error("scan went on after a lower address had answered")
		}
	}
}

// A host that is switched off must not slow down lookups that do not depend on it.
func TestFindTargetDoesNotWaitForOthers(t *testing.T) {
	useTargets(t, map[string]time.Duration{"192.0.2.3": 0, "192.0.2.9": time.Second})
	start := time.Now()
	if got := findTarget(25565, targetIPs, probesAtOnce); got != "192.0.2.3" {
		t.Errorf("got %q, want 192.0.2.3", got)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("took %v", took)
	}
}

func TestFindTargetProbesEveryAllowedHostOnce(t *testing.T) {
	probed, _ := useTargets(t, map[string]time.Duration{"192.0.2.1": 0})
	config.DisallowedHosts = []string{"192.0.2.1"}
	if got := findTarget(25565, targetIPs, probesAtOnce); got != "" {
		t.Fatalf("findTarget = %q, want none", got)
	}
	hosts := probed()
	if len(hosts) != 253 {
		t.Errorf("probed %d hosts, want 253", len(hosts))
	}
	for ip, n := range hosts {
		if n != 1 || ip == "192.0.2.1" {
			t.Errorf("%s probed %d times", ip, n)
		}
	}
}

// The limit for TCP counts scans per client IP. With several probes at a time,
// each of them would weigh more.
func TestResolveTargetProbesOneHostAtATime(t *testing.T) {
	probed, peak := useTargets(t, map[string]time.Duration{"192.0.2.5": 0})
	config.MaxScansPerIP = 1
	config.DisallowedHosts = []string{"192.0.2.2"}
	if got, _, reason := resolveTargetIPWithCacheFlag(25565, "198.51.100.1"); got != "192.0.2.5" {
		t.Errorf("got %q, %q", got, reason)
	}
	if n := len(probed()); n != 4 || peak() != 1 {
		t.Errorf("probed %d hosts, %d at once, want 4 one by one", n, peak())
	}
}

// Forged clients that ask for ports nobody serves can take up all scans for UDP.
// Ports on known hosts must work regardless.
func TestResolveUDPTargetWithoutScan(t *testing.T) {
	probed, _ := useTargets(t, map[string]time.Duration{"192.0.2.77": 0})
	for range cap(udpScans) {
		udpScans <- struct{}{}
	}
	if got, reason := resolveUDPTarget(25565); got != "" || reason != "RATE_LIMIT" {
		t.Errorf("unknown host: got %q, %q, want RATE_LIMIT", got, reason)
	}
	findTarget(25566, targetIPs, probesAtOnce) // someone connects to another port
	before := probed()["192.0.2.1"]
	if got, reason := resolveUDPTarget(25565); got != "192.0.2.77" {
		t.Errorf("known host: got %q, %q", got, reason)
	}
	if probed()["192.0.2.1"] != before {
		t.Error("probed more than the known host")
	}
	for range cap(udpScans) {
		<-udpScans
	}
}

func TestResolveUDPTargetScansOtherHosts(t *testing.T) {
	_, peak := useTargets(t, map[string]time.Duration{"192.0.2.77": 0})
	knownHosts.add(net.ParseIP("192.0.2.5"), true)
	if got, _ := resolveUDPTarget(25565); got != "192.0.2.77" {
		t.Errorf("got %q, want the backend that was not known yet", got)
	}
	if peak() < 2 {
		t.Error("probed hosts one by one, which takes minutes")
	}
	config.DisallowedHosts = []string{"192.0.2.77"}
	if got, reason := resolveUDPTarget(25565); got != "" || reason != "NO_TARGET" {
		t.Errorf("got %q, %q, want NO_TARGET", got, reason)
	}
	if len(udpScans) != 0 {
		t.Error("scan slot not given back")
	}
}

// fakeRedis keeps what GET, SET and INCR work on in memory.
type fakeRedis map[string]string

func (f fakeRedis) DialHook(next redis.DialHook) redis.DialHook { return next }

func (f fakeRedis) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (f fakeRedis) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		key := fmt.Sprint(cmd.Args()[1])
		switch cmd := cmd.(type) {
		case *redis.StringCmd: // GET
			if f[key] == "" {
				cmd.SetErr(redis.Nil)
			}
			cmd.SetVal(f[key])
		case *redis.StatusCmd: // SET
			f[key] = fmt.Sprint(cmd.Args()[2])
		case *redis.IntCmd: // INCR
			n, _ := strconv.Atoi(f[key])
			f[key] = strconv.Itoa(n + 1)
			cmd.SetVal(int64(n + 1))
		}
		return cmd.Err()
	}
}

// Once found, a backend is looked up in Redis. Scans are limited by client IP.
func TestResolveTargetUsesRedis(t *testing.T) {
	probed, _ := useTargets(t, map[string]time.Duration{"192.0.2.3": 0})
	config.MaxScansPerIP = 1
	redisClient.AddHook(fakeRedis{})
	resolve := func(port int) string {
		knownHosts.ips = nil // as after a restart
		ip, cached, reason := resolveTargetIPWithCacheFlag(port, "198.51.100.1")
		return fmt.Sprint(ip, reason, " ", cached)
	}
	if got := resolve(25565); got != "192.0.2.3 false" {
		t.Errorf("first lookup: %s", got)
	}
	if got := resolve(25565); got != "192.0.2.3 true" {
		t.Errorf("second lookup: %s", got)
	}
	if got := fmt.Sprint(knownHosts.list()); got != "[192.0.2.3]" {
		t.Errorf("knows %s, want the cached backend", got)
	}
	if n := probed()["192.0.2.1"]; n != 1 {
		t.Errorf("scanned %d times, want once", n)
	}
	if got := resolve(25566); got != "RATE_LIMIT false" {
		t.Errorf("one scan too many: %s", got)
	}
	config.DisallowedHosts = []string{"192.0.2.3"}
	if got := resolve(25565); got != "RATE_LIMIT false" {
		t.Errorf("cached backend that is not allowed any more: %s", got)
	}
}

// A server on a known host is found without a scan of the others. Clients still
// only get so many lookups, however many connections they open at once.
func TestResolveTargetTriesKnownHostsFirst(t *testing.T) {
	probed, _ := useTargets(t, map[string]time.Duration{"192.0.2.77": 0})
	config.MaxScansPerIP = 2
	redisClient.AddHook(fakeRedis{})
	knownHosts.add(net.ParseIP("192.0.2.77"), true)
	resolve := func(port int) string {
		ip, _, reason := resolveTargetIPWithCacheFlag(port, "198.51.100.1")
		return fmt.Sprint(ip, reason, " ", len(probed()), " ", probed()["192.0.2.77"])
	}
	for port, want := range []string{"192.0.2.77 1 1", "192.0.2.77 1 2", "RATE_LIMIT 1 2"} {
		if got := resolve(port); got != want {
			t.Errorf("lookup %d: got %s, want %s", port, got, want)
		}
	}
}

// Hosts may not react to connections on closed ports. A flood for many ports must
// not have thousands of probes wait for them.
func TestLookupsAreLimited(t *testing.T) {
	_, peak := useTargets(t, nil)
	targetIPs = nil
	for i := range 10 {
		knownHosts.add(net.IPv4(192, 0, 2, byte(i+1)), true)
	}
	var lookups sync.WaitGroup
	for port := range 3 * cap(udpLookups) {
		lookups.Go(func() { resolveUDPTarget(port) })
	}
	lookups.Wait()
	if max := 10 * cap(udpLookups); peak() > max {
		t.Errorf("%d probes at once, want at most %d", peak(), max)
	}
	if len(udpLookups) != 0 {
		t.Error("place not given back")
	}
}

func TestHostSet(t *testing.T) {
	var h hostSet
	for _, ip := range []net.IP{net.ParseIP("192.0.2.9"), net.IPv4(192, 0, 2, 10).To4(), net.ParseIP("192.0.2.2"), net.IPv4(192, 0, 2, 9).To4()} {
		h.add(ip, false)
	}
	if got := fmt.Sprint(h.list()); got != "[192.0.2.2 192.0.2.9 192.0.2.10]" {
		t.Errorf("got %s", got)
	}

	for i := range 100 {
		h.add(net.IPv4(192, 0, 2, byte(100+i)), false)
	}
	if n := len(h.list()); n != probesAtOnce {
		t.Errorf("knows %d hosts that serve nothing, want %d", n, probesAtOnce)
	}
	h.add(net.IPv4(192, 0, 2, 1), true)
	if got := h.list()[0].String(); got != "192.0.2.1" {
		t.Error("no room for a host that serves something")
	}
}

// A host that refuses a connection exists, and may well serve the next port.
func TestCheckPortRemembersHostThatRefuses(t *testing.T) {
	useTargets(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if checkPortWithTimeout(net.IPv4(127, 0, 0, 1), port, time.Second) {
		t.Fatal("closed port reported open")
	}
	if got := fmt.Sprint(knownHosts.list()); got != "[127.0.0.1]" {
		t.Errorf("knows %s, want 127.0.0.1", got)
	}
}
