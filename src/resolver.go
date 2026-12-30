package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func redisKey(parts ...string) string {
	return fmt.Sprintf("%s%s", config.RedisPrefix, strings.Join(parts, ":"))
}

// probe reports whether a host accepts connections on a port. A var so tests
// can substitute one that does not touch the network.
var probe = checkPortWithTimeout

func checkPortWithTimeout(ip net.IP, port int, timeout time.Duration) bool {
	if ip.To4() == nil {
		return false
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if errors.Is(err, syscall.ECONNREFUSED) {
		knownHosts.add(ip, false)
	}
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// probeTimeout is how long to wait for a host to answer on the given port.
func probeTimeout(port int) time.Duration {
	if ms, ok := config.Timeouts[strconv.Itoa(port)]; ok {
		return time.Duration(ms) * time.Millisecond
	}
	return time.Second
}

// resolveTargetIPWithCacheFlag finds a backend host serving the given port,
// preferring the Redis-cached mapping. The bool return reports a cache hit.
// On failure the returned IP is empty and reason is "RATE_LIMIT" or "NO_TARGET".
func resolveTargetIPWithCacheFlag(port int, clientIP string) (string, bool, string) {
	if ip := cachedTarget(port); ip != "" {
		return ip, true, ""
	}

	redisScanKey := redisKey("scan", clientIP)
	scanned, _ := redisClient.Incr(ctx, redisScanKey).Result()
	if scanned == 1 {
		redisClient.Expire(ctx, redisScanKey, time.Duration(config.MaxScansPerIPTimeout)*time.Second)
	}
	if scanned > int64(config.MaxScansPerIP) {
		return "", false, "RATE_LIMIT"
	}

	if ip := tryKnownHosts(port, tcpLookups); ip != "" {
		return ip, false, ""
	}
	if ip := findTarget(port, targetIPs, 1); ip != "" {
		return ip, false, ""
	}
	return "", false, "NO_TARGET"
}

// udpScans limits how many scans UDP clients can have running at once. The
// limit per client IP cannot do that, because a UDP source address can be
// forged.
var udpScans = make(chan struct{}, 8)

// resolveUDPTarget finds a backend host serving the given UDP port. On failure
// the returned IP is empty and reason is "RATE_LIMIT" or "NO_TARGET".
func resolveUDPTarget(port int) (target, reason string) {
	if ip := cachedTarget(port); ip != "" {
		return ip, ""
	}
	if ip := tryKnownHosts(port, udpLookups); ip != "" {
		return ip, ""
	}

	select {
	case udpScans <- struct{}{}:
		defer func() { <-udpScans }()
	default:
		return "", "RATE_LIMIT"
	}
	if ip := findTarget(port, targetIPs, probesAtOnce); ip != "" {
		return ip, ""
	}
	return "", "NO_TARGET"
}

// tcpLookups and udpLookups limit on how many ports the known hosts can be tried
// at once. Where hosts do not react to connections on closed ports, a flood would
// otherwise leave tens of thousands of them waiting.
var tcpLookups, udpLookups = make(chan struct{}, 128), make(chan struct{}, 128)

// tryKnownHosts looks for a backend where nearly all are, so that finding it does
// not take a scan. It waits until there is room in lookups.
func tryKnownHosts(port int, lookups chan struct{}) string {
	lookups <- struct{}{}
	defer func() { <-lookups }()
	return findTarget(port, knownHosts.list(), probesAtOnce)
}

// probesAtOnce is how many hosts to probe at the same time when trying them one
// by one would take too long.
const probesAtOnce = 32

// knownHosts remembers which addresses in the target range have a host, because
// it has answered on some port, if only to refuse. Usually these are few.
var knownHosts hostSet

type hostSet struct {
	mu  sync.Mutex
	ips []net.IP // lowest address first
}

// add remembers a host. One that has not served any port is left out if there are
// already so many that a lookup cannot try them all at the same time.
func (h *hostSet) add(ip net.IP, serves bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ip = ip.To16()
	i, found := slices.BinarySearchFunc(h.ips, ip, func(a, b net.IP) int { return bytes.Compare(a, b) })
	if !found && (serves || len(h.ips) < probesAtOnce) {
		h.ips = slices.Insert(h.ips, i, ip)
	}
}

func (h *hostSet) list() []net.IP {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.ips)
}

// cachedTarget returns the backend Redis holds for the port, or "" if there is
// none or it no longer answers.
func cachedTarget(port int) string {
	cachedIP, err := redisClient.Get(ctx, redisKey("map", strconv.Itoa(port))).Result()
	if err != nil {
		return ""
	}
	ip := net.ParseIP(cachedIP)
	_, cidr, _ := net.ParseCIDR(config.TargetCIDR)
	if ip == nil || !cidr.Contains(ip) || slices.Contains(config.DisallowedHosts, cachedIP) || !probe(ip, port, probeTimeout(port)) {
		return ""
	}
	knownHosts.add(ip, true)
	return cachedIP
}

// findTarget looks for a backend on the given hosts, except disallowed ones,
// probing them in groups of the given size. It caches and returns the first in
// the list that accepts a connection on the port, or "" if none does. It does not
// wait for hosts further down the list, as one that is switched off takes long.
func findTarget(port int, hosts []net.IP, atOnce int) string {
	for group := range slices.Chunk(hosts, atOnce) {
		accepts := make([]chan bool, len(group))
		for i, ip := range group {
			accepts[i] = make(chan bool, 1)
			if slices.Contains(config.DisallowedHosts, ip.String()) {
				accepts[i] <- false
				continue
			}
			go func() { accepts[i] <- probe(ip, port, probeTimeout(port)) }()
		}
		for i, ip := range group {
			if !<-accepts[i] {
				continue
			}
			knownHosts.add(ip, true)
			redisClient.Set(ctx, redisKey("map", strconv.Itoa(port)), ip.String(), time.Duration(config.RedisTTL)*time.Second)
			return ip.String()
		}
	}
	return ""
}

// generateTargetIPs expands a CIDR into usable IPv4 host addresses,
// excluding the network and broadcast addresses.
func generateTargetIPs(cidr string) ([]net.IP, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); inc(ip) {
		dup := make(net.IP, len(ip))
		copy(dup, ip)
		if dup.To4() != nil {
			ips = append(ips, dup)
		}
	}
	if len(ips) > 2 {
		return ips[1 : len(ips)-1], nil
	}
	return []net.IP{}, nil
}

func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
