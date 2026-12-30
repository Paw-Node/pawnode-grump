package main

import (
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (near, far *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialed, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dialed.Close(); accepted.Close() })
	return dialed.(*net.TCPConn), accepted.(*net.TCPConn)
}

// startRelay runs relayTCP between a player and a backend, and returns their
// ends plus a channel that closes when the relay has let go of both.
func startRelay(t *testing.T) (player, backend *net.TCPConn, released chan struct{}) {
	t.Helper()
	player, clientSide := tcpPair(t)
	backendSide, backend := tcpPair(t)
	// So that a relay that gets stuck fails the test instead of hanging it.
	player.SetDeadline(time.Now().Add(5 * time.Second))
	backend.SetDeadline(time.Now().Add(5 * time.Second))
	released = make(chan struct{})
	go func() {
		relayTCP(clientSide, backendSide)
		close(released)
	}()
	return player, backend, released
}

func shortenCloseTimeout(t *testing.T, d time.Duration) {
	prev := tcpCloseTimeout
	t.Cleanup(func() { tcpCloseTimeout = prev })
	tcpCloseTimeout = d
}

func waitReleased(t *testing.T, released chan struct{}) {
	t.Helper()
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("relay still holds the connections")
	}
}

// A player who leaves must not leave a backend connection behind, even if the
// backend never reacts.
func TestRelayTCPReleasesBackendThatIgnoresClose(t *testing.T) {
	shortenCloseTimeout(t, 100*time.Millisecond)

	for _, how := range []string{"close", "reset"} {
		t.Run(how, func(t *testing.T) {
			player, backend, released := startRelay(t)
			player.Write([]byte("hello"))
			if _, err := io.ReadFull(backend, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
			backend.Write([]byte("welcome"))
			if _, err := io.ReadFull(player, make([]byte, 7)); err != nil {
				t.Fatal(err)
			}
			if how == "reset" {
				player.SetLinger(0)
			}
			player.Close()
			waitReleased(t, released)
		})
	}
}

// The backend may not even read any more, because it is stuck itself, sending
// something to the player.
func TestRelayTCPReleasesStuckBackend(t *testing.T) {
	shortenCloseTimeout(t, 100*time.Millisecond)
	player, backend, released := startRelay(t)
	var sending sync.WaitGroup
	for _, conn := range []*net.TCPConn{player, backend} {
		sending.Go(func() {
			conn.SetWriteDeadline(time.Now().Add(time.Second))
			for {
				if _, err := conn.Write(make([]byte, 1<<20)); err != nil {
					return // no buffer has any room left
				}
			}
		})
	}
	sending.Wait()
	player.SetLinger(0)
	player.Close()
	waitReleased(t, released)
}

// A backend that does react is released at once, not after tcpCloseTimeout.
func TestRelayTCPTellsBackendThatPlayerLeft(t *testing.T) {
	player, backend, released := startRelay(t)
	player.Close()

	if _, err := backend.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("backend read = %v, want EOF", err)
	}
	backend.Close()
	waitReleased(t, released)
}

// A client may finish sending before it has read the answer, which can go on for
// as long as it takes.
func TestRelayTCPKeepsHalfClosedConnectionOpen(t *testing.T) {
	shortenCloseTimeout(t, 500*time.Millisecond)
	player, backend, released := startRelay(t)
	player.Write([]byte("request"))
	player.CloseWrite()

	request, err := io.ReadAll(backend)
	if err != nil || string(request) != "request" {
		t.Fatalf("backend got %q, %v", request, err)
	}
	for range 30 {
		backend.Write([]byte("answer "))
		time.Sleep(50 * time.Millisecond)
	}
	backend.Close()

	answer, err := io.ReadAll(player)
	if err != nil || string(answer) != strings.Repeat("answer ", 30) {
		t.Fatalf("player got %q, %v", answer, err)
	}
	waitReleased(t, released)
}
