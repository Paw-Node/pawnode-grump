package main

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// fakeGame is a UDP game server on loopback that answers "x" with "re:x", and
// remembers what it got from whom.
type fakeGame struct {
	port int
	sock *net.UDPConn

	mu  sync.Mutex
	got map[netip.AddrPort][]string
}

func startGame(t *testing.T, port int) *fakeGame {
	t.Helper()
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sock.Close() })
	g := &fakeGame{port: sock.LocalAddr().(*net.UDPAddr).Port, sock: sock, got: map[netip.AddrPort][]string{}}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := sock.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			g.mu.Lock()
			g.got[src] = append(g.got[src], string(buf[:n]))
			g.mu.Unlock()
			sock.WriteToUDPAddrPort(append([]byte("re:"), buf[:n]...), src)
		}
	}()
	return g
}

// sources returns the addresses the server has heard from.
func (g *fakeGame) sources() []netip.AddrPort {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.SortedFunc(maps.Keys(g.got), netip.AddrPort.Compare)
}

// newTestProxy returns a proxy that only has as many upstream sockets, and so
// clients per port, as there are slots.
func newTestProxy(t *testing.T, slots int) *udpProxy {
	prev := config
	t.Cleanup(func() { config = prev })
	config = Config{TargetCIDR: "192.0.2.0/24", ListenAddr: "127.0.0.1"}
	x := newUDPProxy()
	x.upstreams = x.upstreams[:slots]
	return x
}

// forward makes the proxy forward a port on loopback to each of the games.
func (x *udpProxy) forward(t *testing.T, games ...*fakeGame) []*udpPort {
	t.Helper()
	var ports []*udpPort
	for _, g := range games {
		sock, err := listenUDP("udp", &net.UDPAddr{IP: net.ParseIP(config.ListenAddr)})
		if err != nil {
			t.Fatal(err)
		}
		p := newUDPPort(x, g.port, sock)
		p.resolve = func(int) (string, string) { return "127.0.0.1", "" }
		x.ports[uint16(g.port)] = p
		ports = append(ports, p)
	}
	var serving sync.WaitGroup
	for _, p := range ports {
		serving.Go(p.serve)
	}
	t.Cleanup(func() {
		for _, p := range ports {
			p.sock.Close()
		}
		serving.Wait()
		x.mu.Lock()
		defer x.mu.Unlock()
		for _, sock := range x.upstreams {
			if sock != nil {
				sock.Close()
			}
		}
	})
	return ports
}

// lookUpWith makes the next datagram start a lookup that calls resolve.
func (p *udpPort) lookUpWith(resolve func(port int) (target, reason string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.resolve = resolve
	p.lookedUp, p.answered = time.Time{}, time.Time{}
}

type udpPlayer struct {
	t    *testing.T
	sock *net.UDPConn
}

// newPlayer returns a client that only accepts datagrams from the address it
// sends to, like most games do.
func newPlayer(t *testing.T, p *udpPort) *udpPlayer {
	t.Helper()
	port := p.sock.LocalAddr().(*net.UDPAddr).Port
	sock, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sock.Close() })
	return &udpPlayer{t, sock}
}

func (p *udpPlayer) send(msg string) {
	p.t.Helper()
	if _, err := p.sock.Write([]byte(msg)); err != nil {
		p.t.Fatal(err)
	}
}

// receive returns the next datagram, or "" if none arrives in time.
func (p *udpPlayer) receive(wait time.Duration) string {
	buf := make([]byte, 65535)
	p.sock.SetReadDeadline(time.Now().Add(wait))
	n, err := p.sock.Read(buf)
	if err != nil {
		return ""
	}
	return string(buf[:n])
}

func (p *udpPlayer) ask(msg string) {
	p.t.Helper()
	p.send(msg)
	if got := p.receive(5 * time.Second); got != "re:"+msg {
		p.t.Fatalf("asked %q, got %q", msg, got)
	}
}

// Every client gets the answers to its own datagrams, from the address it sent
// them to, also when ports share the sockets towards their backends. And no
// server gets its own answers back.
func TestUDPRepliesReachTheirClient(t *testing.T) {
	games := []*fakeGame{startGame(t, 0), startGame(t, 0)}
	ports := newTestProxy(t, 3).forward(t, games...)
	var players []*udpPlayer
	for i := range 6 {
		players = append(players, newPlayer(t, ports[i%2]))
	}
	for round := range 10 {
		for i, p := range players {
			p.ask(fmt.Sprintf("player %d round %d", i, round))
		}
	}

	if a, b := games[0].sources(), games[1].sources(); len(a) != 3 || !slices.Equal(a, b) {
		t.Errorf("the servers heard from %v and %v, want the same 3 sockets", a, b)
	}
	for _, g := range games {
		for src, got := range g.got {
			if len(got) != 10 {
				t.Errorf("%s sent %d datagrams, want 10", src, len(got))
			}
		}
	}
}

// Before the first lookup is done there is nowhere to send a datagram, but it is
// not lost.
func TestUDPFirstDatagramWaitsForLookup(t *testing.T) {
	p := newTestProxy(t, 8).forward(t, startGame(t, 0))[0]
	blocked := make(chan struct{})
	release := sync.OnceFunc(func() { close(blocked) })
	defer release()
	p.lookUpWith(func(int) (string, string) { <-blocked; return "127.0.0.1", "" })

	player := newPlayer(t, p)
	player.send("hello")
	player.send("again")
	if got := player.receive(50 * time.Millisecond); got != "" {
		t.Fatalf("got %q before the lookup was done", got)
	}
	release()
	if got := player.receive(5 * time.Second); got != "re:hello" {
		t.Fatalf("got %q after the lookup", got)
	}
}

// A lookup can take long. Whoever plays on the port must not notice.
func TestUDPLookupHoldsUpNobody(t *testing.T) {
	p := newTestProxy(t, 8).forward(t, startGame(t, 0))[0]
	playing := newPlayer(t, p)
	playing.ask("before")

	blocked := make(chan struct{})
	defer close(blocked)
	started := make(chan struct{})
	p.lookUpWith(func(int) (string, string) { close(started); <-blocked; return "127.0.0.1", "" })
	playing.ask("during")
	<-started
	for i := range 20 {
		playing.ask(fmt.Sprint("still during ", i))
	}
	newPlayer(t, p).ask("joining")
}

// However many clients knock, a port has one lookup at a time, not too often, and
// none while its backend answers.
func TestUDPLookupsAreRare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newUDPPort(newTestProxy(t, 8), 25565, nil)
		var lookups atomic.Int32
		p.resolve = func(int) (string, string) {
			lookups.Add(1)
			time.Sleep(time.Second)
			return "", "NO_TARGET"
		}
		knock := func(seconds int) {
			for i := range seconds * 100 {
				p.relay(testClient(i), nil)
				time.Sleep(10 * time.Millisecond)
			}
		}

		// One takes a second, and the next can start 5 seconds later.
		knock(17)
		if n := lookups.Load(); n != 3 {
			t.Errorf("%d lookups in 17 s without a backend, want 3", n)
		}

		p.target = netip.MustParseAddr("192.0.2.5")
		p.slot(testClient(0))
		for range 20 {
			p.clientIn(0, p.target)
			if _, _, lookup := p.backend(); lookup {
				t.Fatal("lookup although the backend answers")
			}
			time.Sleep(time.Second)
		}
		time.Sleep(5 * time.Second)
		if _, _, lookup := p.backend(); !lookup {
			t.Error("no lookup although the backend has gone silent")
		}
	})
}

func testClient(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i >> 16)}), uint16(i))
}

// When a server moves to another host, its clients move along.
func TestUDPClientsFollowBackend(t *testing.T) {
	p := newUDPPort(newTestProxy(t, 8), 25565, nil)
	old, moved := netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("192.0.2.9")
	client := testClient(1)
	p.target = old
	slot, _, _ := p.slot(client)
	if got := p.clientIn(slot, old); got != client {
		t.Fatalf("reply from the backend goes to %v, want %v", got, client)
	}

	p.resolve = func(int) (string, string) { return moved.String(), "" }
	p.lookUp()
	if target, _, _ := p.backend(); target != moved {
		t.Errorf("traffic goes to %v, want %v", target, moved)
	}
	if again, isNew, _ := p.slot(client); again != slot || isNew {
		t.Error("client lost its slot")
	}
	if got := p.clientIn(slot, moved); got != client {
		t.Errorf("reply from the new backend goes to %v, want %v", got, client)
	}
	if got := p.clientIn(slot, old); got.IsValid() {
		t.Error("the old backend still reaches the client")
	}

	// The server may be back at any moment.
	p.resolve = func(int) (string, string) { return "", "NO_TARGET" }
	p.lookUp()
	if target, _, _ := p.backend(); target != moved {
		t.Errorf("traffic goes to %v while the server restarts, want %v", target, moved)
	}
}

// A server that restarts is still in touch with its clients, on the same address.
func TestUDPServerRestart(t *testing.T) {
	game := startGame(t, 0)
	player := newPlayer(t, newTestProxy(t, 8).forward(t, game)[0])
	player.ask("before")

	game.sock.Close()
	for range 3 {
		player.send("lost")
		time.Sleep(10 * time.Millisecond)
	}
	restarted := startGame(t, game.port)
	player.ask("after")
	if a, b := game.sources(), restarted.sources(); !slices.Equal(a, b) {
		t.Errorf("client was at %v before the restart, and at %v after", a, b)
	}
}

// When a port is full, clients that are not active have to make room. Forged ones
// that show up once are never active.
func TestUDPSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newUDPPort(newTestProxy(t, 4), 25565, nil)
		p.target = netip.MustParseAddr("192.0.2.5")
		next := 0
		arrive := func() (netip.AddrPort, int, bool) {
			next++
			slot, _, ok := p.slot(testClient(next))
			return testClient(next), slot, ok
		}
		keepSending := func(c netip.AddrPort, times int, pause time.Duration) {
			t.Helper()
			want := p.slots[c]
			for range times {
				if slot, isNew, ok := p.slot(c); slot != want || isNew || !ok {
					t.Fatalf("%v had slot %d, now %d, %v, %v", c, want, slot, isNew, ok)
				}
				time.Sleep(pause)
			}
		}

		player, _, _ := arrive()
		slow, _, _ := arrive()
		for range 100 {
			keepSending(player, 5, 100*time.Millisecond)
			keepSending(slow, 1, 0)
			arrive() // takes turns with the one before it in the other two slots
		}

		// Active clients have earned some time in which they can be silent.
		time.Sleep(10 * time.Second)
		for range 100 {
			arrive()
			time.Sleep(10 * time.Millisecond)
		}
		keepSending(player, 1, 0)
		if _, ok := p.slots[slow]; ok {
			t.Error("a client that was silent for 10 s after 100 datagrams kept its slot")
		}

		// Nobody loses a slot when all are active.
		var active []netip.AddrPort
		for c := range p.slots {
			active = append(active, c)
		}
		for range 100 {
			for _, c := range active {
				keepSending(c, 1, 20*time.Millisecond)
			}
		}
		if _, _, ok := arrive(); ok {
			t.Error("a new client got the slot of an active one")
		}
	})
}

// While a player loads the next map, only the server sends. If somebody else got
// the slot then, they would also get what the server sends to the player.
func TestUDPSilentPlayerKeepsSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newUDPPort(newTestProxy(t, 4), 25565, nil)
		p.target = netip.MustParseAddr("192.0.2.5")
		player := testClient(0)
		slot, _, _ := p.slot(player)
		for i := range 600 {
			if got := p.clientIn(slot, p.target); got != player {
				t.Fatalf("after %d s, replies go to %v", i/10, got)
			}
			p.slot(testClient(i + 1))
			time.Sleep(100 * time.Millisecond)
		}
	})
}

// A single request can cause many answers, but not a claim to the slot.
func TestUDPAnswersDoNotAddUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newUDPPort(newTestProxy(t, 1), 25565, nil)
		p.target = netip.MustParseAddr("192.0.2.5")
		p.slot(testClient(1))
		for range 100 {
			p.clientIn(0, p.target)
		}
		if _, _, ok := p.slot(testClient(2)); ok {
			t.Error("a client lost its slot while the server was sending to it")
		}
		time.Sleep(udpCredit)
		if _, _, ok := p.slot(testClient(2)); !ok {
			t.Error("100 answers earned a client more time than one")
		}
	})
}

// A client that left gets nothing any more, even if the server goes on, and the
// next one takes its slot.
func TestUDPClientLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newUDPPort(newTestProxy(t, 8), 25565, nil)
		p.target = netip.MustParseAddr("192.0.2.5")
		slot, _, _ := p.slot(testClient(1))
		for range 5 {
			time.Sleep(udpIdleTimeout)
			p.slot(testClient(1))
		}
		for range 10000 {
			p.slot(testClient(1))
		}
		for left := udpIdleTimeout; left > 0; left -= 100 * time.Millisecond {
			if got := p.clientIn(slot, p.target); got != testClient(1) {
				t.Fatalf("reply goes to %v with %v left, want the client", got, left)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if other, _, _ := p.slot(testClient(2)); other == slot {
			t.Error("a client that may still be there lost its slot")
		}
		for range 10 {
			time.Sleep(100 * time.Millisecond)
			p.slot(testClient(2))
		}
		if got := p.clientIn(slot, p.target); got.IsValid() {
			t.Errorf("reply goes to %v long after the client left", got)
		}
		if other, _, _ := p.slot(testClient(3)); other != slot {
			t.Errorf("new client got slot %d, want the free slot %d", other, slot)
		}
	})
}

// A port only accepts so many new clients a second. One that comes back is worth
// more than one that shows up for the first time.
func TestUDPNewClientLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newUDPPort(newTestProxy(t, udpMaxClients), 25565, nil)
		accepted := func(from, to int) (n int) {
			for i := from; i < to; i++ {
				if _, _, ok := p.slot(testClient(i)); ok {
					n++
				}
			}
			return n
		}
		const max = udpNewClients
		if n := accepted(0, 5*max); n != max {
			t.Errorf("accepted %d of %d new clients at once, want %d", n, 5*max, max)
		}
		// Two of them can have the same place in the memory for refused clients.
		back := accepted(5*max-10, 5*max)
		if back < 8 {
			t.Errorf("accepted %d of 10 clients that came back", back)
		}
		if n := accepted(max, 4*max); n != max-back {
			t.Errorf("accepted %d more clients that came back, want %d", n, max-back)
		}
		if n := accepted(0, max); n != max {
			t.Errorf("only %d of %d clients still served", n, max)
		}
		time.Sleep(time.Second)
		if n := accepted(5*max, 6*max); n != max {
			t.Errorf("accepted %d of %d new clients a second later", n, max)
		}
	})
}

// The same from outside: neither does the player notice the flood, nor somebody
// who joins on another port.
func TestUDPFloodSparesPlayers(t *testing.T) {
	game := startGame(t, 0)
	ports := newTestProxy(t, 8).forward(t, game, startGame(t, 0))
	playing := newPlayer(t, ports[0])
	playing.ask("start")
	for i := range 60 {
		newPlayer(t, ports[0]).ask("forged")
		time.Sleep(20 * time.Millisecond) // so that they do not all have credit
		if i%5 == 0 {
			playing.ask(fmt.Sprint("still here ", i))
			newPlayer(t, ports[1]).ask("joining")
		}
	}

	game.mu.Lock()
	defer game.mu.Unlock()
	if n := len(game.got); n != 8 {
		t.Errorf("the server heard from %d sockets, want 8", n)
	}
	for _, got := range game.got {
		if got[0] == "start" && !slices.ContainsFunc(got, func(s string) bool { return s == "forged" }) {
			return
		}
	}
	t.Error("the player had to share a slot with forged clients")
}

func TestUDPDropsForgedBackendAddress(t *testing.T) {
	game := startGame(t, 0)
	x := newTestProxy(t, 8)
	_, x.targets, _ = net.ParseCIDR("127.0.0.0/8")
	player := newPlayer(t, x.forward(t, game)[0])
	player.send("hello")
	if got := player.receive(100 * time.Millisecond); got != "" {
		t.Errorf("got %q for an address in the target range", got)
	}
	if got := game.sources(); len(got) != 0 {
		t.Errorf("the server heard from %v", got)
	}
}

// A disallowed host is never a backend. If it is a router that does NAT, players
// have its address.
func TestUDPServesDisallowedHostInTargetRange(t *testing.T) {
	x := newTestProxy(t, 8)
	_, x.targets, _ = net.ParseCIDR("127.0.0.0/8")
	config.DisallowedHosts = []string{"127.0.0.1"}
	newPlayer(t, x.forward(t, startGame(t, 0))[0]).ask("hello")
}

// A ban applies to a client that is already connected, in both directions. A
// socket for all addresses reports IPv4 clients as IPv6 ones.
func TestUDPBan(t *testing.T) {
	prev := bouncer
	t.Cleanup(func() { bouncer = prev })
	for _, listenAddr := range []string{"127.0.0.1", "0.0.0.0"} {
		t.Run(listenAddr, func(t *testing.T) {
			bouncer = &crowdsecBouncer{bannedIPs: map[string]struct{}{}}
			game := startGame(t, 0)
			x := newTestProxy(t, 8)
			config.ListenAddr = listenAddr
			player := newPlayer(t, x.forward(t, game)[0])
			player.ask("hello")

			bouncer.mu.Lock()
			bouncer.addLocked("127.0.0.1")
			bouncer.mu.Unlock()
			src := game.sources()[0]
			game.sock.WriteToUDPAddrPort([]byte("news"), src)
			player.send("banned")
			if got := player.receive(100 * time.Millisecond); got != "" {
				t.Errorf("banned client got %q", got)
			}
			game.mu.Lock()
			defer game.mu.Unlock()
			if got := strings.Join(game.got[src], " "); got != "hello" {
				t.Errorf("server got %q, want only what came before the ban", got)
			}
		})
	}
}

// The log says who was served, not every datagram.
func TestUDPLogsClientOnce(t *testing.T) {
	game := startGame(t, 0)
	synctest.Test(t, func(t *testing.T) {
		x := newTestProxy(t, 8)
		p := newUDPPort(x, game.port, nil)
		p.target, p.answered = netip.MustParseAddr("127.0.0.1"), time.Now()
		udpServedLines.left, udpServedLines.last = udpMaxLogLines, time.Now()
		for i := range 30 {
			p.relay(testClient(i%3), []byte("hello"))
		}
		if n := udpMaxLogLines - udpServedLines.left; n != 3 {
			t.Errorf("%v lines for 3 clients", n)
		}
		for _, sock := range x.upstreams {
			if sock != nil {
				sock.Close()
			}
		}
	})
}

// Sockets are closed when nobody has used them for long, and open again if needed.
func TestUDPClosesIdleSockets(t *testing.T) {
	x := newTestProxy(t, 2)
	p := x.forward(t, startGame(t, 0))[0]
	players := []*udpPlayer{newPlayer(t, p), newPlayer(t, p)}
	for _, player := range players {
		player.ask("hello")
	}
	x.mu.Lock()
	idle, busy := x.upstreams[p.port%2], x.upstreams[(p.port+1)%2]
	idle.used = idle.used.Add(-udpIdleTimeout - time.Second)
	busy.used = idle.used
	x.mu.Unlock()
	players[1].ask("still here")
	x.mu.Lock()
	busy.used = busy.used.Add(-udpIdleTimeout + time.Minute)
	x.mu.Unlock()

	x.closeIdle()
	if idle.SetDeadline(time.Now()) == nil {
		t.Error("idle socket still open")
	}
	if busy.SetReadDeadline(time.Time{}) != nil {
		t.Error("closed a socket that is in use")
	}
	for _, player := range players {
		player.ask("back again")
	}
}

func TestUDPKnowsLocalNetworks(t *testing.T) {
	x := newTestProxy(t, 1)
	for ip, want := range map[string]bool{"127.0.0.1": true, "127.0.0.99": true, "198.51.100.1": false} {
		if got := x.isLocal(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isLocal(%s) = %v", ip, got)
		}
	}
}

// A client with the broadcast address of the network can only be a forged one, and
// answering it would reach everybody there.
func TestUDPSocketsDoNotBroadcast(t *testing.T) {
	sock, err := listenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	sock.raw.Control(func(fd uintptr) {
		if on, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST); on != 0 || err != nil {
			t.Errorf("SO_BROADCAST = %d, %v", on, err)
		}
	})
}

func TestLimiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := limiter{max: 100}
		for range 3 {
			allowed := 0
			for range 500 {
				if l.allow() {
					allowed++
				}
			}
			if allowed != 100 {
				t.Errorf("allowed %d of 500 events at once, want 100", allowed)
			}
			time.Sleep(time.Minute)
		}
	})
}

// A flood must not use up all that is allowed in a second at its beginning, as a
// client that tries again once a second could then be too late every time.
func TestLimiterSpreadsEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := limiter{max: 100}
		for l.allow() {
		}
		for i := range 50 {
			allowed := 0
			for range 100 {
				time.Sleep(time.Millisecond)
				if l.allow() {
					allowed++
				}
			}
			if allowed < 9 || allowed > 11 {
				t.Errorf("allowed %d events in tenth of a second %d, want 10", allowed, i)
			}
		}
	})
}
