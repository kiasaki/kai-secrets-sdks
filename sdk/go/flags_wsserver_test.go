package myst

// A minimal feature-flag server for the tests: the snapshot, the WebSocket
// upgrade and the metrics intake, spoken by hand so the client meets a real
// socket and a real handshake rather than a stub of one.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kiasaki/kai-secrets-sdks/protocol"
)

type flagTestServer struct {
	t      *testing.T
	server *httptest.Server

	mu            sync.Mutex
	set           protocol.FlagSet
	snapshots     int
	handshakes    int
	metrics       []flagMetricBatch
	metricsStatus int
	streams       []*flagTestConn
	dropped       int
	autoDrop      bool // close the first stream right after its first snapshot
	connected     chan struct{}
	refetched     chan struct{} // closed when a snapshot is fetched after a drop
}

func newFlagTestServer(t *testing.T, set protocol.FlagSet) *flagTestServer {
	t.Helper()
	s := &flagTestServer{t: t, set: set, connected: make(chan struct{}), refetched: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handle)
	s.server = httptest.NewServer(mux)
	t.Cleanup(s.server.Close)
	return s
}

func (s *flagTestServer) URL() string { return s.server.URL }

func (s *flagTestServer) handle(w http.ResponseWriter, r *http.Request) {
	if got, want := r.Header.Get("Authorization"), "Bearer "+protocol.FlagToken("42", "production", flagTestKey); got != want {
		s.t.Errorf("Authorization = %q, want the derived token", got)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/flags/stream"):
		s.stream(w, r)
	case strings.HasSuffix(r.URL.Path, "/flags"):
		s.snapshot(w, r)
	case strings.HasSuffix(r.URL.Path, "/flag-metrics"):
		s.metric(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *flagTestServer) snapshot(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.snapshots++
	set := s.set
	if s.dropped > 0 {
		select {
		case <-s.refetched:
		default:
			close(s.refetched)
		}
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", fmt.Sprintf("%q", fmt.Sprint(set.Version)))
	_ = json.NewEncoder(w).Encode(set)
}

func (s *flagTestServer) metric(w http.ResponseWriter, r *http.Request) {
	var batch flagMetricBatch
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err == nil {
		err = json.Unmarshal(body, &batch)
	}
	if err != nil {
		s.t.Errorf("metrics body: %v", err)
	}
	s.mu.Lock()
	s.metrics = append(s.metrics, batch)
	status := s.metricsStatus
	s.mu.Unlock()
	if status == 0 {
		status = http.StatusNoContent
	}
	w.WriteHeader(status)
}

func (s *flagTestServer) stream(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Version") != "13" || r.Header.Get("Sec-WebSocket-Key") == "" {
		http.Error(w, "not a websocket handshake", http.StatusBadRequest)
		return
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		s.t.Errorf("hijack: %v", err)
		return
	}
	accept := flagAccept(r.Header.Get("Sec-WebSocket-Key"))
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	// The hijacked connReader panics once read past its buffer, so copy what
	// was already buffered and read the socket from there.
	var pending []byte
	if n := buffered.Reader.Buffered(); n > 0 {
		pending, _ = buffered.Reader.Peek(n)
	}
	stream := &flagTestConn{t: s.t, conn: conn, reader: bufio.NewReader(io.MultiReader(bytes.NewReader(pending), conn)), pongs: make(chan []byte, 4)}

	s.mu.Lock()
	s.handshakes++
	s.streams = append(s.streams, stream)
	set := s.set
	first := s.dropped == 0 && s.autoDrop
	s.mu.Unlock()
	select {
	case <-s.connected:
	default:
		close(s.connected)
	}
	if err := stream.write(frameText, snapshotMessage(s.t, set)); err != nil {
		return
	}
	if first {
		// Hand the stream over to the reconnect path: the client saw this
		// snapshot and the socket ends without a close frame.
		s.mu.Lock()
		s.set = protocol.FlagSet{Version: set.Version + 1, Flags: []protocol.Flag{{Key: "checkout-v2", Enabled: true, Percentage: 10000}}}
		s.dropped++
		s.mu.Unlock()
		_ = stream.conn.Close()
		return
	}
	// This loop owns the reader: a pong is handed to the test through the
	// channel rather than by a second reader on the same buffer.
	for {
		opcode, payload, err := stream.read()
		if err != nil {
			return
		}
		switch opcode {
		case frameClose:
			_ = stream.write(frameClose, payload)
			return
		case framePong:
			select {
			case stream.pongs <- append([]byte(nil), payload...):
			default:
			}
		}
	}
}

// push replaces the server's snapshot and sends it to every open stream.
func (s *flagTestServer) push(set protocol.FlagSet) {
	s.mu.Lock()
	s.set = set
	streams := append([]*flagTestConn(nil), s.streams...)
	s.mu.Unlock()
	for _, stream := range streams {
		if err := stream.write(frameText, snapshotMessage(s.t, set)); err != nil {
			s.t.Logf("push: %v", err)
		}
	}
}

// ping sends a ping frame to every open stream.
func (s *flagTestServer) ping(payload string) {
	s.mu.Lock()
	streams := append([]*flagTestConn(nil), s.streams...)
	s.mu.Unlock()
	for _, stream := range streams {
		if err := stream.write(framePing, []byte(payload)); err != nil {
			s.t.Logf("ping: %v", err)
		}
	}
}

// dropStreams closes every open stream without a close frame, which is what a
// restarted server looks like to a client.
func (s *flagTestServer) dropStreams() {
	s.mu.Lock()
	s.dropped++
	streams := append([]*flagTestConn(nil), s.streams...)
	s.streams = nil
	s.mu.Unlock()
	for _, stream := range streams {
		_ = stream.conn.Close()
	}
}

func (s *flagTestServer) counts() (snapshots, handshakes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshots, s.handshakes
}

func (s *flagTestServer) metricBatches() []flagMetricBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]flagMetricBatch(nil), s.metrics...)
}

func (s *flagTestServer) lastPong(wait time.Duration) ([]byte, error) {
	s.mu.Lock()
	streams := append([]*flagTestConn(nil), s.streams...)
	s.mu.Unlock()
	if len(streams) == 0 {
		return nil, fmt.Errorf("no open stream")
	}
	select {
	case payload := <-streams[0].pongs:
		return payload, nil
	case <-time.After(wait):
		return nil, fmt.Errorf("no pong within %v", wait)
	}
}

func snapshotMessage(t *testing.T, set protocol.FlagSet) []byte {
	t.Helper()
	b, err := json.Marshal(struct {
		Type    string          `json:"type"`
		Version int64           `json:"version"`
		Flags   []protocol.Flag `json:"flags"`
	}{Type: "flags", Version: set.Version, Flags: set.Flags})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// flagTestConn is the server end of one upgraded connection.
type flagTestConn struct {
	t      *testing.T
	conn   net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
	pongs  chan []byte
}

func (c *flagTestConn) write(opcode byte, payload []byte) error {
	frame := []byte{0x80 | opcode}
	switch n := len(payload); {
	case n < 126:
		frame = append(frame, byte(n))
	case n <= 0xffff:
		frame = append(frame, 126, byte(n>>8), byte(n))
	default:
		frame = append(frame, 127)
		frame = binary.BigEndian.AppendUint64(frame, uint64(n))
	}
	frame = append(frame, payload...)
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.conn.Write(frame)
	return err
}

// read returns one client frame, and fails the test if the client did not mask
// it: RFC 6455 §5.3 requires every client frame to be masked.
func (c *flagTestConn) read() (byte, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(c.reader, head[:]); err != nil {
		return 0, nil, err
	}
	opcode := head[0] & 0x0f
	if masked := head[1]&0x80 != 0; !masked {
		c.t.Error("client sent an unmasked frame")
		return 0, nil, fmt.Errorf("unmasked client frame")
	}
	length := int64(head[1] & 0x7f)
	switch length {
	case 126:
		var extended [2]byte
		if _, err := io.ReadFull(c.reader, extended[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(extended[:]))
	case 127:
		var extended [8]byte
		if _, err := io.ReadFull(c.reader, extended[:]); err != nil {
			return 0, nil, err
		}
		length = int64(binary.BigEndian.Uint64(extended[:]))
	}
	var mask [4]byte
	if _, err := io.ReadFull(c.reader, mask[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.reader, payload); err != nil {
		return 0, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return opcode, payload, nil
}
