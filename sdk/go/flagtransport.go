package myst

// The default FlagSource: the HTTP snapshot and a WebSocket stream, both
// spoken by hand over the standard library, because the module has no
// dependencies and a snapshot stream is a few hundred lines of RFC 6455.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/kiasaki/kai-secrets-sdks/protocol"
)

// flagSnapshotBytes bounds a snapshot response: 200 flags of a few hundred
// bytes each, with room to spare.
const flagSnapshotBytes = 1 << 20

// flagFrameBytes bounds one stream frame. The server never fragments, and a
// whole snapshot arrives in one text frame.
const flagFrameBytes = 1 << 20

// The handshake GUID from RFC 6455 §4.2.2.
const flagWebSocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	frameText  = 0x1
	frameClose = 0x8
	framePing  = 0x9
	framePong  = 0xa
)

type flagTransport struct {
	base           *url.URL // Base API URL, for the dial and the Host header.
	path           string   // …/applications/{app}/environments/{env}
	token          string
	client         *http.Client
	connectTimeout time.Duration
	idleTimeout    time.Duration
}

func (t *flagTransport) Snapshot(ctx context.Context) (protocol.FlagSet, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, t.endpoint()+"/flags", nil)
	if err != nil {
		return protocol.FlagSet{}, errors.New("myst: flags snapshot request could not be built")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+t.token)
	response, err := t.client.Do(request)
	if err != nil {
		return protocol.FlagSet{}, errors.New("myst: flags snapshot unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return protocol.FlagSet{}, fmt.Errorf("myst: flags snapshot answered %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, flagSnapshotBytes+1))
	if err != nil || len(body) > flagSnapshotBytes {
		return protocol.FlagSet{}, errors.New("myst: flags snapshot could not be read")
	}
	var set protocol.FlagSet
	if err := json.Unmarshal(body, &set); err != nil {
		return protocol.FlagSet{}, errors.New("myst: flags snapshot is not valid json")
	}
	return set, nil
}

func (t *flagTransport) endpoint() string {
	return t.base.Scheme + "://" + t.base.Host + t.path
}

// Watch streams snapshots until ctx is done or the stream breaks. It returns
// the reason the stream ended; the caller owns the reconnect policy.
func (t *flagTransport) Watch(ctx context.Context, update func(protocol.FlagSet)) error {
	conn, err := t.dial(ctx)
	if err != nil {
		return errors.New("myst: flags stream unreachable")
	}
	socket, err := t.handshake(conn)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer socket.close()
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			// Tell the server why, then drop the connection so a read that is
			// blocked on a quiet stream returns at once.
			_ = socket.write(frameClose, []byte{0x03, 0xe8})
			socket.close()
		case <-stopped:
		}
	}()
	for {
		opcode, payload, err := socket.read()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		switch opcode {
		case frameText:
			var message struct {
				Type    string          `json:"type"`
				Version int64           `json:"version"`
				Flags   []protocol.Flag `json:"flags"`
			}
			if err := json.Unmarshal(payload, &message); err != nil {
				return errors.New("myst: flags stream sent malformed json")
			}
			if message.Type != "flags" {
				continue // A future message kind: ignore, do not guess.
			}
			update(protocol.FlagSet{Version: message.Version, Flags: message.Flags})
		case framePing:
			if err := socket.write(framePong, payload); err != nil {
				return err
			}
		case framePong:
		case frameClose:
			return errors.New("myst: flags stream closed by the server")
		default:
			return errors.New("myst: flags stream sent an unsupported frame")
		}
	}
}

func (t *flagTransport) dial(ctx context.Context) (net.Conn, error) {
	address := t.base.Host
	if t.base.Port() == "" {
		if t.base.Scheme == "https" {
			address = net.JoinHostPort(t.base.Hostname(), "443")
		} else {
			address = net.JoinHostPort(t.base.Hostname(), "80")
		}
	}
	dialer := &net.Dialer{Timeout: t.connectTimeout}
	if t.base.Scheme != "https" {
		return dialer.DialContext(ctx, "tcp", address)
	}
	// loopback HTTP is the only plaintext case validURL allows, so a test
	// listener needs no certificate.
	tlsDialer := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: t.base.Hostname()}}
	return tlsDialer.DialContext(ctx, "tcp", address)
}

func (t *flagTransport) handshake(conn net.Conn) (*flagSocket, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, errors.New("myst: flags stream could not be prepared")
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	request := "GET " + t.path + "/flags/stream HTTP/1.1\r\n" +
		"Host: " + t.base.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Authorization: Bearer " + t.token + "\r\n\r\n"
	if t.connectTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(t.connectTimeout))
	}
	if _, err := io.WriteString(conn, request); err != nil {
		return nil, errors.New("myst: flags stream handshake failed")
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return nil, errors.New("myst: flags stream handshake failed")
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("myst: flags stream handshake answered %d", response.StatusCode)
	}
	if len(response.Header.Values("Sec-Websocket-Accept")) == 0 || response.Header.Get("Sec-Websocket-Accept") != flagAccept(key) {
		return nil, errors.New("myst: flags stream handshake was not accepted")
	}
	_ = conn.SetDeadline(time.Time{})
	return &flagSocket{conn: conn, reader: reader, idle: t.idleTimeout}, nil
}

// flagAccept is the server's answer to Sec-WebSocket-Key.
func flagAccept(key string) string {
	sum := sha1.Sum([]byte(key + flagWebSocketGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// flagSocket is one upgraded connection. Writes are serialised because the
// context watcher sends a close frame while the read loop may be sending a pong.
type flagSocket struct {
	conn   net.Conn
	reader *bufio.Reader
	idle   time.Duration
	mu     sync.Mutex
}

func (s *flagSocket) close() error { return s.conn.Close() }

func (s *flagSocket) write(opcode byte, payload []byte) error {
	if len(payload) > 125 && opcode >= frameClose {
		return errors.New("myst: flags stream control frame too large")
	}
	frame := make([]byte, 0, len(payload)+14)
	frame = append(frame, 0x80|opcode) // FIN, never fragmented
	switch n := len(payload); {
	case n < 126:
		frame = append(frame, 0x80|byte(n))
	case n <= 0xffff:
		frame = append(frame, 0x80|126, byte(n>>8), byte(n))
	default:
		frame = append(frame, 0x80|127)
		frame = binary.BigEndian.AppendUint64(frame, uint64(n))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return errors.New("myst: flags stream could not mask a frame")
	}
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := s.conn.Write(frame); err != nil {
		return errors.New("myst: flags stream write failed")
	}
	return nil
}

func (s *flagSocket) read() (byte, []byte, error) {
	if s.idle > 0 {
		_ = s.conn.SetReadDeadline(time.Now().Add(s.idle))
	}
	var head [2]byte
	if _, err := io.ReadFull(s.reader, head[:]); err != nil {
		return 0, nil, errors.New("myst: flags stream stopped answering")
	}
	final := head[0]&0x80 != 0
	opcode := head[0] & 0x0f
	masked := head[1]&0x80 != 0
	length := int64(head[1] & 0x7f)
	switch length {
	case 126:
		var extended [2]byte
		if _, err := io.ReadFull(s.reader, extended[:]); err != nil {
			return 0, nil, errors.New("myst: flags stream stopped answering")
		}
		length = int64(binary.BigEndian.Uint16(extended[:]))
	case 127:
		var extended [8]byte
		if _, err := io.ReadFull(s.reader, extended[:]); err != nil {
			return 0, nil, errors.New("myst: flags stream stopped answering")
		}
		if value := binary.BigEndian.Uint64(extended[:]); value > flagFrameBytes {
			return 0, nil, errors.New("myst: flags stream frame is too large")
		} else {
			length = int64(value)
		}
	}
	if length > flagFrameBytes {
		return 0, nil, errors.New("myst: flags stream frame is too large")
	}
	var mask [4]byte
	if masked {
		// RFC 6455 says a server never masks; tolerate it rather than fail,
		// but the bytes are unmasked either way.
		if _, err := io.ReadFull(s.reader, mask[:]); err != nil {
			return 0, nil, errors.New("myst: flags stream stopped answering")
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(s.reader, payload); err != nil {
		return 0, nil, errors.New("myst: flags stream stopped answering")
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	if opcodeIsControl(opcode) {
		if !final || length > 125 {
			return 0, nil, errors.New("myst: flags stream sent a malformed control frame")
		}
		return opcode, payload, nil
	}
	if opcode == frameText && !final {
		// The server never fragments a snapshot, and a reader that cannot
		// reassemble one must not pretend half a snapshot is a snapshot.
		return 0, nil, errors.New("myst: flags stream fragmented a snapshot")
	}
	if !final {
		return 0, nil, errors.New("myst: flags stream sent an unsupported frame")
	}
	return opcode, payload, nil
}

func opcodeIsControl(opcode byte) bool { return opcode&0x8 != 0 }
