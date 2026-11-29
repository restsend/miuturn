// Differential test: raw TURN clients (no pion) doing relay↔relay with BOTH
// allocations transported over TCP. Isolates miuturn from pion's DTLS/turnc:
// if this passes while TestRealPionRelayTCP fails, the stall is pion-side;
// if it fails, miuturn's relay↔relay over TCP-transport is broken.
package main

import (
	"testing"
	"time"
)

func TestRawRelayRelayOverTCPTransport(t *testing.T) {
	_, tcpAddr := ensureServer(t)
	realm := getEnv("MIUTURN_REALM", "test-realm")
	user := getEnv("MIUTURN_USER", "admin")
	pass := getEnv("MIUTURN_PASS", "password")

	a, err := allocateTCP(tcpAddr, realm, user, pass)
	if err != nil {
		t.Fatalf("A allocate over TCP: %v", err)
	}
	defer a.tcpConn.Close()
	b, err := allocateTCP(tcpAddr, realm, user, pass)
	if err != nil {
		t.Fatalf("B allocate over TCP: %v", err)
	}
	defer b.tcpConn.Close()
	t.Logf("A relay=%s B relay=%s", a.relay, b.relay)

	if err := a.channelBind(b.relay, 0x4000); err != nil {
		t.Fatalf("A channelbind: %v", err)
	}
	if err := b.channelBind(a.relay, 0x4000); err != nil {
		t.Fatalf("B channelbind: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	payload := []byte("raw-relay-relay-tcp-transport")

	// A -> B via ChannelData over the TCP transport.
	if err := a.writeChannelData(0x4000, payload); err != nil {
		t.Fatalf("A chanSend: %v", err)
	}
	frame := make([]byte, 4096)
	b.tcpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := readTCPFrame(b.tcpConn, frame)
	if err != nil {
		t.Fatalf("B read: %v", err)
	}
	if n < 4 || string(frame[4:n]) != string(payload) {
		t.Fatalf("B payload mismatch: n=%d got %q", n, frame[4:min(n, 64)])
	}
	t.Logf("A->B OK (%d bytes)", n-4)

	// B -> A.
	if err := b.writeChannelData(0x4000, payload); err != nil {
		t.Fatalf("B chanSend: %v", err)
	}
	a.tcpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err = readTCPFrame(a.tcpConn, frame)
	if err != nil {
		t.Fatalf("A read: %v", err)
	}
	if n < 4 || string(frame[4:n]) != string(payload) {
		t.Fatalf("A payload mismatch: n=%d got %q", n, frame[4:min(n, 64)])
	}
	t.Logf("B->A OK (%d bytes)", n-4)
}
