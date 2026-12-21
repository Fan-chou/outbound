package vision

import (
	"bytes"
	"net"
	"testing"
)

// TestConnWriteToRelaysWithoutSockets covers a conn whose underlay is not a
// socket and a destination that is not one either, so there is nothing to
// splice: conns built in tests, and transports that wrap the stream.
// getUnderlayTCPConnUnixConn returns its arguments untouched for them, and
// the unchecked assertions in WriteTo panicked on those.
func TestConnWriteToRelaysWithoutSockets(t *testing.T) {
	client, server := net.Pipe()
	defer func() {
		_ = client.Close()
		_ = server.Close()
	}()
	// Several buffer loads, so the relay loops instead of returning after one.
	payload := bytes.Repeat([]byte("direct payload "), 1000)
	go func() {
		_, _ = server.Write(payload)
		_ = server.Close()
	}()

	vc := &Conn{Conn: client, toReadDirect: true}
	vc.reader = &readWrapper{directRead: true, vision: vc}
	var dst bytes.Buffer
	n, err := vc.WriteTo(&dst)
	if err != nil {
		t.Fatalf("WriteTo = %d, %v, want a nil error at EOF", n, err)
	}
	if n != int64(len(payload)) || !bytes.Equal(dst.Bytes(), payload) {
		t.Fatalf("WriteTo relayed %d bytes, want %d identical ones", n, len(payload))
	}
}
