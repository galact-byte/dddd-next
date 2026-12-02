// Package netguard routes native scanner connections through tandemsec's
// per-run authorization relay. A configured but unavailable relay never falls
// back to a direct connection. Standalone dddd-next retains its native dialer.
package netguard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

const maxDatagram = 65507

var ErrDenied = errors.New("controlled scanner connection refused")

// Dialer implements the standard context dialer interfaces used by database
// drivers and proxy clients. Operation is fixed by the module, not by targets.
type Dialer struct{ Operation string }

func Enabled() bool {
	return os.Getenv("TANDEMSEC_SCAN_GATE") != "" || os.Getenv("TANDEMSEC_SCAN_TOKEN") != ""
}

func (d Dialer) Dial(network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

func (d Dialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

func (d Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !Enabled() {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	endpoint, token := os.Getenv("TANDEMSEC_SCAN_GATE"), os.Getenv("TANDEMSEC_SCAN_TOKEN")
	gatewayHost, _, err := net.SplitHostPort(endpoint)
	ip := net.ParseIP(gatewayHost)
	if err != nil || ip == nil || !ip.IsLoopback() || len(token) < 32 {
		return nil, ErrDenied
	}
	if d.Operation != "active_scan" && d.Operation != "exploit" {
		return nil, ErrDenied
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		network = "tcp"
	case "udp", "udp4", "udp6":
		network = "udp"
	default:
		return nil, ErrDenied
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, ErrDenied
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, ErrDenied
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(handshakeCtx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	accepted := false
	defer func() {
		if !accepted {
			_ = connection.Close()
		}
	}()
	deadline, _ := handshakeCtx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		return nil, err
	}
	cancelRead := context.AfterFunc(handshakeCtx, func() { _ = connection.Close() })
	defer cancelRead()
	header := struct {
		Token     string `json:"token"`
		Operation string `json:"operation"`
		Network   string `json:"network"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
	}{token, d.Operation, network, host, port}
	if err := json.NewEncoder(connection).Encode(header); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(io.LimitReader(connection, 4097))
	line, err := reader.ReadBytes('\n')
	if err != nil || len(line) > 4096 {
		return nil, ErrDenied
	}
	var response struct {
		OK bool `json:"ok"`
	}
	if json.Unmarshal(line, &response) != nil || !response.OK {
		return nil, ErrDenied
	}
	// Preserve any stream bytes coalesced with the handshake response. The
	// header's bounded reader must not cap the subsequent protocol stream.
	buffered := make([]byte, reader.Buffered())
	if _, err := io.ReadFull(reader, buffered); err != nil {
		return nil, err
	}
	if !cancelRead() && handshakeCtx.Err() != nil {
		return nil, handshakeCtx.Err()
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	var result net.Conn = &bufferedConn{Conn: connection, buffered: buffered}
	if network == "udp" {
		result = &datagramConn{Conn: result}
	}
	accepted = true
	return result, nil
}

type bufferedConn struct {
	net.Conn
	buffered []byte
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if len(c.buffered) != 0 {
		n := copy(p, c.buffered)
		c.buffered = c.buffered[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

type datagramConn struct {
	net.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (c *datagramConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var size uint16
	if err := binary.Read(c.Conn, binary.BigEndian, &size); err != nil {
		return 0, err
	}
	if int(size) > maxDatagram {
		return 0, ErrDenied
	}
	packet := make([]byte, int(size))
	if _, err := io.ReadFull(c.Conn, packet); err != nil {
		return 0, err
	}
	return copy(p, packet), nil
}
func (c *datagramConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if len(p) > maxDatagram {
		return 0, errors.New("UDP payload exceeds limit")
	}
	frame := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p)))
	copy(frame[2:], p)
	if _, err := io.Copy(c.Conn, bytes.NewReader(frame)); err != nil {
		return 0, err
	}
	return len(p), nil
}
