package main

import (
	"errors"
	"hash/maphash"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// udpBufSize is the size of the largest datagram that gets through whole.
	udpBufSize = 16 << 10

	// udpMaxClients is how many clients a port can have at a time.
	udpMaxClients = 8192

	// udpIdleTimeout is how long a client can be silent before it counts as gone
	// and gets no more replies.
	udpIdleTimeout = 2 * time.Minute

	// udpCredit is how much longer a client keeps its slot for every datagram it
	// sends after its first. When a port has no slots left, a new client gets the
	// one that has been without credit the longest. So forged clients that show up
	// once take slots from each other, and players keep theirs.
	udpCredit = 125 * time.Millisecond

	// udpNewClients is how many new clients a second a port accepts, and as many
	// again that were refused before. This keeps most of a flood away from the
	// backend, and as forged clients rarely come back, a real one usually gets in on
	// its second try.
	udpNewClients = 400

	// udpLocalQueue is how much may wait in the socket of a port when a client on a
	// local network gets something, about half of what fits by default.
	udpLocalQueue = 100 << 10

	// udpLookupInterval is the least time between two lookups of a backend. There
	// are none while the backend answers.
	udpLookupInterval = 5 * time.Second

	// udpMaxLogLines is how many log lines a second UDP clients can cause by
	// being served, and as many again by being turned away.
	udpMaxLogLines = 100
)

// udpProxy forwards all UDP ports. A backend answers to the address a datagram
// came from, so every client of a port needs a source port of its own. Those come
// from a set of sockets that the ports share: a client in slot n of a port always
// goes out through the same socket, and what the backend of that port sends there
// is for this client. That way forged clients cost hardly more than an entry in
// the table of the port they are after, and do not get in the way on others.
type udpProxy struct {
	targets *net.IPNet
	local   []net.Addr // networks this host is on
	ports   map[uint16]*udpPort
	started time.Time

	mu        sync.Mutex
	upstreams []*udpSocket // towards the backends, open only while in use

	refused     [1 << 20]atomic.Uint32 // hashes of clients that were refused
	refusedSeed maphash.Seed
}

func newUDPProxy() *udpProxy {
	// Leave enough files for TCP.
	files := syscall.Rlimit{Cur: 2 * udpMaxClients}
	syscall.Getrlimit(syscall.RLIMIT_NOFILE, &files)
	_, targets, _ := net.ParseCIDR(config.TargetCIDR)
	local, _ := net.InterfaceAddrs()
	return &udpProxy{
		targets:     targets,
		local:       local,
		ports:       make(map[uint16]*udpPort),
		started:     time.Now(),
		upstreams:   make([]*udpSocket, min(udpMaxClients, files.Cur/2)),
		refusedSeed: maphash.MakeSeed(),
	}
}

func startUDP(ports []int) {
	x := newUDPProxy()
	for _, port := range ports {
		sock, err := listenUDP("udp", &net.UDPAddr{IP: net.ParseIP(config.ListenAddr), Port: port})
		if err != nil {
			logFatal("UDP listen error", map[string]interface{}{"port": port, "error": err.Error()})
		}
		x.ports[uint16(port)] = newUDPPort(x, port, sock)
	}
	for _, p := range x.ports {
		go p.serve()
	}
	go func() {
		for range time.Tick(udpIdleTimeout) {
			x.closeIdle()
		}
	}()
}

// upstream returns the socket for a slot of a port. Ports start with different
// ones, so that those with a single client do not all share the first.
func (x *udpProxy) upstream(p *udpPort, slot int) (*udpSocket, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	i := (p.port + slot) % len(x.upstreams)
	if x.upstreams[i] == nil {
		sock, err := listenUDP("udp4", nil)
		if err != nil {
			return nil, err
		}
		x.upstreams[i] = sock
		go x.relayReplies(i, sock)
	}
	x.upstreams[i].used = time.Now()
	return x.upstreams[i], nil
}

// closeIdle closes the upstream sockets that only had clients that are gone.
func (x *udpProxy) closeIdle() {
	var idle []*udpSocket
	x.mu.Lock()
	for i, sock := range x.upstreams {
		if sock != nil && time.Since(sock.used) > udpIdleTimeout {
			idle = append(idle, sock)
			x.upstreams[i] = nil
		}
	}
	x.mu.Unlock()
	for _, sock := range idle {
		sock.Close()
	}
}

// relayReplies passes on what backends send to one of the upstream sockets.
func (x *udpProxy) relayReplies(i int, sock *udpSocket) {
	buf := make([]byte, udpBufSize)
	for {
		n, src, err := sock.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		p := x.ports[src.Port()]
		if err != nil || p == nil {
			continue
		}
		slot := (i + len(x.upstreams) - p.port%len(x.upstreams)) % len(x.upstreams)
		client := p.clientIn(slot, src.Addr())
		if !client.IsValid() || isBanned(client.Addr().String()) {
			continue
		}
		// What goes to an address on a local network that nobody has waits for
		// seconds. When these are forged, there has to be room left for others.
		if x.isLocal(client.Addr()) && p.sock.queued() > udpLocalQueue {
			continue
		}
		p.sock.send(buf[:n], client)
	}
}

func (x *udpProxy) isLocal(ip netip.Addr) bool {
	return slices.ContainsFunc(x.local, func(a net.Addr) bool {
		network, ok := a.(*net.IPNet)
		return ok && network.Contains(ip.AsSlice())
	})
}

func (x *udpProxy) isTarget(ip netip.Addr) bool {
	return x.targets.Contains(ip.AsSlice()) && !slices.Contains(config.DisallowedHosts, ip.String())
}

// wasRefused reports whether a client has been refused by a port before, which it
// is from now on. Others that are refused can overwrite the memory of it, but with
// 100,000 of them a second that still takes some seconds.
func (x *udpProxy) wasRefused(client netip.AddrPort, port int) bool {
	type key struct {
		client netip.AddrPort
		port   int
	}
	hash := maphash.Comparable(x.refusedSeed, key{client, port})
	return x.refused[hash%uint64(len(x.refused))].Swap(uint32(hash>>32)) == uint32(hash>>32)
}

// udpPort is one forwarded port.
type udpPort struct {
	proxy   *udpProxy
	port    int
	sock    *udpSocket                             // towards the clients
	resolve func(port int) (target, reason string) // a field so tests can substitute it

	mu         sync.Mutex
	slots      map[netip.AddrPort]int
	clients    []udpClient     // by slot
	credit     []time.Duration // by slot, separate because that makes the search for the lowest much faster
	newClients limiter
	retries    limiter

	target   netip.Addr // the last backend found, invalid if there was none yet
	reason   string     // why there is none, empty until the first lookup is done
	looking  bool       // a lookup is running
	lookedUp time.Time  // when the last one was done
	answered time.Time  // when the backend last sent something
}

// udpClient is a client that has a slot. When it was heard and when its credit
// runs out are times since the proxy started.
type udpClient struct {
	addr  netip.AddrPort
	heard time.Duration // when it last sent something
}

func (c udpClient) gone(now time.Duration) bool {
	return now-c.heard > udpIdleTimeout
}

func newUDPPort(x *udpProxy, port int, sock *udpSocket) *udpPort {
	return &udpPort{
		proxy:      x,
		port:       port,
		sock:       sock,
		resolve:    resolveUDPTarget,
		slots:      make(map[netip.AddrPort]int),
		newClients: limiter{max: udpNewClients},
		retries:    limiter{max: udpNewClients},
	}
}

// serve passes on what clients send. They all depend on this loop, so nothing
// slow may happen in it.
func (p *udpPort) serve() {
	buf := make([]byte, udpBufSize)
	for {
		n, client, err := p.sock.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err == nil {
			p.relay(netip.AddrPortFrom(client.Addr().Unmap(), client.Port()), buf[:n])
		}
	}
}

func (p *udpPort) relay(client netip.AddrPort, data []byte) {
	if isBanned(client.Addr().String()) {
		p.log("BANNED", client, "-")
		return
	}
	// A backend is never a client. If it looks like one the address is forged, and
	// relaying would have servers answer each other forever.
	if p.proxy.isTarget(client.Addr()) {
		p.log("LOOP", client, "-")
		return
	}

	target, reason, lookup := p.backend()
	switch {
	case target.IsValid() && lookup:
		go p.lookUp()
	case lookup:
		data = slices.Clone(data)
		go func() {
			p.lookUp()
			p.relay(client, data)
		}()
		return
	case !target.IsValid():
		if reason != "" {
			p.log(reason, client, "-")
		}
		return
	}

	slot, isNew, ok := p.slot(client)
	if !ok {
		p.log("RATE_LIMIT", client, "-")
		return
	}
	upstream, err := p.proxy.upstream(p, slot)
	if err == nil {
		err = upstream.send(data, netip.AddrPortFrom(target, uint16(p.port)))
	}
	if err != nil {
		p.log("ERROR", client, target.String())
	} else if isNew {
		p.log("RELAY", client, target.String())
	}
}

// backend returns where the port's traffic goes, or why it goes nowhere. If it is
// time for a lookup, the caller has to do it.
func (p *udpPort) backend() (target netip.Addr, reason string, lookup bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.looking && time.Since(p.lookedUp) > udpLookupInterval && time.Since(p.answered) > udpLookupInterval {
		p.looking, lookup = true, true
	}
	return p.target, p.reason, lookup
}

func (p *udpPort) lookUp() {
	target, reason := p.resolve(p.port)

	p.mu.Lock()
	defer p.mu.Unlock()
	// If there is none now, the server may just be restarting where it was.
	if addr, err := netip.ParseAddr(target); err == nil {
		p.target = addr
	}
	p.reason = reason
	p.looking = false
	p.lookedUp = time.Now()
}

// slot returns the client's slot. A new client gets one, unless too many want one
// or the clients that have them are all active.
func (p *udpPort) slot(client netip.AddrPort) (slot int, isNew, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Since(p.proxy.started)

	if slot, ok := p.slots[client]; ok {
		p.clients[slot].heard = now
		p.credit[slot] = min(max(p.credit[slot], now)+udpCredit, now+udpIdleTimeout)
		return slot, false, true
	}
	if !p.newClients.allow() && !(p.proxy.wasRefused(client, p.port) && p.retries.allow()) {
		return 0, false, false
	}

	if len(p.clients) > 0 {
		slot = slices.Index(p.credit, slices.Min(p.credit))
	}
	switch {
	case len(p.clients) > 0 && p.clients[slot].gone(now):
	case len(p.clients) < len(p.proxy.upstreams):
		slot = len(p.clients)
		p.clients = append(p.clients, udpClient{})
		p.credit = append(p.credit, 0)
	case p.credit[slot] > now:
		return 0, false, false
	}
	delete(p.slots, p.clients[slot].addr)
	p.slots[client] = slot
	p.clients[slot] = udpClient{client, now}
	p.credit[slot] = now
	return slot, true, true
}

// clientIn returns who gets what src sent for a slot, which is nobody if src is
// not the backend or the client is gone.
func (p *udpPort) clientIn(slot int, src netip.Addr) netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	if src != p.target || slot >= len(p.clients) {
		return netip.AddrPort{}
	}
	p.answered = time.Now()
	now := p.answered.Sub(p.proxy.started)
	if p.clients[slot].gone(now) {
		return netip.AddrPort{}
	}
	// A player who loads a map can be silent while the server is not. This does not
	// add up, or a server that answers a lot would make it cheap for forged clients
	// to keep their slots.
	p.credit[slot] = max(p.credit[slot], now+udpCredit)
	return p.clients[slot].addr
}

func (p *udpPort) log(result string, client netip.AddrPort, target string) {
	lines := &udpTurnedAwayLines
	if result == "RELAY" {
		lines = &udpServedLines
	}
	if lines.allow() {
		logEvent("UDP", result, client.Addr().String(), int(client.Port()), target, p.port, nil)
	}
}

// Forged clients must not flood the log, which CrowdSec has to parse. Those that
// are served have a limit of their own, so that it still shows who played where.
var (
	udpServedLines     = limiter{max: udpMaxLogLines, log: "Too many new UDP clients, some were not logged"}
	udpTurnedAwayLines = limiter{max: udpMaxLogLines, log: "Too many dropped UDP packets, some were not logged"}
)

// limiter allows a number of events a second. When there are more, it spreads them
// out. Otherwise a flood would use up each second's share right away, and a client
// that tries again once a second could come too late every time.
type limiter struct {
	max float64
	log string // what to log when there were more, empty for nothing

	mu      sync.Mutex
	left    float64 // events allowed at the time of last
	last    time.Time
	refused int // since logged
	logged  time.Time
}

func (l *limiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.left = min(l.max, l.left+l.max*now.Sub(l.last).Seconds())
	l.last = now
	if l.left < 1 {
		l.refused++
		return false
	}
	l.left--
	if l.log != "" && l.refused > 0 && now.Sub(l.logged) >= time.Second {
		logJSON("warn", l.log, map[string]interface{}{"count": l.refused})
		l.refused, l.logged = 0, now
	}
	return true
}

// udpSocket is a UDP socket that can send without waiting.
type udpSocket struct {
	*net.UDPConn
	raw  syscall.RawConn
	ipv4 bool      // otherwise it takes IPv6 addresses, with IPv4 ones mapped into them
	used time.Time // when a client last sent something through it, for closeIdle
}

func listenUDP(network string, addr *net.UDPAddr) (*udpSocket, error) {
	conn, err := net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	// Go allows broadcasts, but the only one who would cause any is a forged client.
	raw.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 0)
	})
	return &udpSocket{UDPConn: conn, raw: raw, ipv4: conn.LocalAddr().(*net.UDPAddr).IP.To4() != nil}, err
}

// send drops the datagram if there is no room for it in the socket's buffer. The
// methods of net.UDPConn wait for room, and as all sockets are shared, one address
// that does not take its datagrams could hold up everybody else.
func (s *udpSocket) send(data []byte, to netip.AddrPort) error {
	var addr syscall.Sockaddr = &syscall.SockaddrInet6{Addr: to.Addr().As16(), Port: int(to.Port())}
	if s.ipv4 {
		addr = &syscall.SockaddrInet4{Addr: to.Addr().As4(), Port: int(to.Port())}
	}
	var sent error
	err := s.raw.Write(func(fd uintptr) bool {
		sent = syscall.Sendto(int(fd), data, 0, addr)
		return true
	})
	return errors.Join(err, sent)
}

// queued returns how many bytes in the socket's buffer have not been sent yet.
func (s *udpSocket) queued() (n int) {
	s.raw.Control(func(fd uintptr) { n, _ = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ) })
	return n
}
