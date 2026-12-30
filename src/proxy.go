package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"
)

// tcpCloseTimeout is how often a connection is checked once one side has finished
// with it. If the other side has not sent anything since the last time, it ends.
// NAT routers give up on such connections about as fast. A var so tests can
// shorten it.
var tcpCloseTimeout = time.Minute

func handleTCP(port int) {
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", config.ListenAddr, port))
	if err != nil {
		logFatal("TCP listen error", map[string]interface{}{"port": port, "error": err.Error()})
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			startTime := time.Now()
			defer c.Close()
			srcAddr := c.RemoteAddr().String()
			srcIP, srcPortStr, err := net.SplitHostPort(srcAddr)
			if err != nil {
				logJSON("warn", "Malformed source address", map[string]interface{}{"proto": "TCP", "src_addr": srcAddr, "dst_port": port})
				return
			}
			srcPort, err := strconv.Atoi(srcPortStr)
			if err != nil {
				logJSON("warn", "Malformed source address", map[string]interface{}{"proto": "TCP", "src_addr": srcAddr, "dst_port": port})
				return
			}

			if isBanned(srcIP) {
				logEvent("TCP", "BANNED", srcIP, srcPort, "-", port, nil)
				return
			}

			targetIP, fromCache, reason := resolveTargetIPWithCacheFlag(port, srcIP)
			if targetIP == "" {
				logEvent("TCP", reason, srcIP, srcPort, "-", port, nil)
				return
			}

			dstConn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", targetIP, port), time.Second)
			if err != nil {
				logEvent("TCP", "TIMEOUT", srcIP, srcPort, targetIP, port, nil)
				return
			}
			defer dstConn.Close()

			cacheStatus := "UNCACHED"
			if fromCache {
				cacheStatus = "CACHED"
			}

			logEvent("TCP", "ACCEPT", srcIP, srcPort, targetIP, port, map[string]interface{}{
				"duration_ms":  time.Since(startTime).Milliseconds(),
				"cache_status": cacheStatus,
			})

			relayTCP(c.(*net.TCPConn), dstConn.(*net.TCPConn))
		}(conn)
	}
}

func handleUDP(port int) {
	addr := net.UDPAddr{Port: port, IP: net.ParseIP(config.ListenAddr)}
	sock, err := net.ListenUDP("udp", &addr)
	if err != nil {
		logFatal("UDP listen error", map[string]interface{}{"port": port, "error": err.Error()})
	}
	defer sock.Close()

	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := sock.ReadFromUDP(buf)
		if err != nil {
			continue
		}

		if isBanned(clientAddr.IP.String()) {
			logEvent("UDP", "BANNED", clientAddr.IP.String(), clientAddr.Port, "-", port, nil)
			continue
		}

		targetIP, _, reason := resolveTargetIPWithCacheFlag(port, clientAddr.IP.String())
		if targetIP == "" {
			logEvent("UDP", reason, clientAddr.IP.String(), clientAddr.Port, "-", port, nil)
			continue
		}

		_, err = sock.WriteToUDP(buf[:n], &net.UDPAddr{IP: net.ParseIP(targetIP), Port: port})
		result := "RELAY"
		if err != nil {
			result = "ERROR"
		}
		logEvent("UDP", result, clientAddr.IP.String(), clientAddr.Port, targetIP, port, nil)
	}
}

// relayTCP copies data both ways until both sides are done. When one side
// finishes, the other is told and may go on, but only while it keeps sending.
// Without that limit, a backend that does not react to its player leaving would
// keep the connection open for good.
func relayTCP(client, backend *net.TCPConn) {
	pipe := func(dst, src *net.TCPConn) {
		n, err := io.Copy(dst, src)
		for n > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			src.SetReadDeadline(time.Now().Add(tcpCloseTimeout))
			n, err = io.Copy(dst, src)
		}
		dst.CloseWrite()
		dst.SetReadDeadline(time.Now().Add(tcpCloseTimeout))
		if err != nil {
			// One of them is gone. The other may not even read what is left for it.
			src.SetWriteDeadline(time.Now().Add(tcpCloseTimeout))
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		pipe(backend, client)
	}()
	pipe(client, backend)
	<-done
}
