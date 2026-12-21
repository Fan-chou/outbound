//go:build linux

package direct

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"golang.org/x/sys/unix"
)

const (
	directPacketReceiverBufferSize = 65535
	// Small tier covers EDNS/DNSSEC and almost all QUIC initial/handshake
	// datagrams. The receiver peeks only the datagram length, then consumes it
	// into the smallest fitting tier so a queue never permanently pins 64 KiB
	// buffers and the first jumbo datagram is preserved.
	directPacketReceiverSmallBufferSize = 8192
	directPacketReceiverBatchSize       = 64
	directPacketReceiverYieldBudget     = 32
)

// packetReceiverRegistry multiplexes direct UDP sockets through one Linux
// epoll reader. The socket itself remains owned by its logical PacketConn;
// only packet readiness and delivery are shared.
type packetReceiverRegistry struct {
	mu                 sync.RWMutex
	started            bool
	epollFD            int
	entries            map[int]*directPacketReceiverEntry
	pollFile           *os.File
	receivedSinceYield int // owned by the receive loop, across descriptors and epoll batches
}

type directPacketReceiverEntry struct {
	fd              int
	raw             syscall.RawConn
	receiveCallback func(uintptr)
	receiveBuffer   []byte
	receiveN        int
	receiveFrom     unix.Sockaddr
	receiveErr      error
	receivePeek     [1]byte
	handler         netproxy.PacketReceiveHandler
	active          atomic.Bool
}

var defaultPacketReceiverRegistry = &packetReceiverRegistry{}

func newPacketReceiverRegistry() *packetReceiverRegistry {
	return defaultPacketReceiverRegistry
}

// RegisterPacketReceiver delivers direct UDP datagrams through the shared
// Linux epoll reader instead of starting one blocking reader per socket.
func (c *directPacketConn) RegisterPacketReceiver(handler netproxy.PacketReceiveHandler) (func(), bool) {
	if c == nil || c.receiver == nil || handler == nil || c.UDPConn == nil {
		return nil, false
	}

	c.receiverMu.Lock()
	if c.receiverStop != nil {
		c.receiverMu.Unlock()
		return nil, false
	}
	c.receiverGeneration++
	generation := c.receiverGeneration
	entry := &directPacketReceiverEntry{handler: handler}
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			entry.active.Store(false)
			c.receiver.unregister(entry)
			c.receiverMu.Lock()
			if c.receiverGeneration == generation {
				c.receiverStop = nil
			}
			c.receiverMu.Unlock()
		})
	}
	c.receiverStop = stop
	if !c.receiver.register(c, entry) {
		c.receiverStop = nil
		c.receiverMu.Unlock()
		return nil, false
	}
	c.receiverMu.Unlock()
	return stop, true
}

func (r *packetReceiverRegistry) register(conn *directPacketConn, entry *directPacketReceiverEntry) bool {
	if conn == nil || entry == nil || entry.handler == nil {
		return false
	}
	fd, err := directPacketReceiverFD(conn)
	if err != nil {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.ensureStartedLocked() {
		return false
	}
	if _, exists := r.entries[fd]; exists {
		return false
	}
	entry.raw, err = conn.SyscallConn()
	if err != nil {
		return false
	}
	entry.receiveCallback = entry.receiveProtected
	entry.fd = fd
	entry.active.Store(true)
	r.entries[fd] = entry
	event := &unix.EpollEvent{
		Events: unix.EPOLLIN | unix.EPOLLERR | unix.EPOLLHUP,
		Fd:     int32(fd),
	}
	if err := unix.EpollCtl(r.epollFD, unix.EPOLL_CTL_ADD, fd, event); err != nil {
		delete(r.entries, fd)
		entry.active.Store(false)
		return false
	}
	return true
}

func (r *packetReceiverRegistry) unregister(entry *directPacketReceiverEntry) {
	if r == nil || entry == nil {
		return
	}
	entry.active.Store(false)
	r.mu.Lock()
	if current, ok := r.entries[entry.fd]; ok && current == entry {
		delete(r.entries, entry.fd)
		if r.started {
			_ = unix.EpollCtl(r.epollFD, unix.EPOLL_CTL_DEL, entry.fd, nil)
		}
	}
	r.mu.Unlock()
}

func (r *packetReceiverRegistry) ensureStartedLocked() bool {
	if r.started {
		return r.epollFD >= 0
	}
	epollFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return false
	}
	// Let Go netpoll wait for epoll readiness. A blocking raw EpollWait
	// can retain a P in syscall until sysmon retakes it, delaying consumers
	// after a fairness yield. The epoll descriptor is itself pollable.
	if err := unix.SetNonblock(epollFD, true); err != nil {
		_ = unix.Close(epollFD)
		return false
	}
	file := os.NewFile(uintptr(epollFD), "direct-udp-epoll")
	// If runtime poll registration failed, retain the ordinary per-socket fallback.
	if err := file.SetReadDeadline(time.Time{}); err != nil {
		_ = file.Close()
		return false
	}
	raw, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return false
	}
	r.pollFile = file
	r.started = true
	r.epollFD = epollFD
	r.entries = make(map[int]*directPacketReceiverEntry)
	go r.loop(raw)
	return true
}

func (r *packetReceiverRegistry) loop(raw syscall.RawConn) {
	events := make([]unix.EpollEvent, 64)
	for {
		var n int
		var waitErr error
		err := raw.Read(func(fd uintptr) bool {
			for {
				n, waitErr = unix.EpollWait(int(fd), events, 0)
				if waitErr == unix.EINTR {
					continue
				}
				return n > 0 || waitErr != nil
			}
		})
		if err == nil {
			err = waitErr
		}
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			r.fail(err)
			return
		}
		for i := 0; i < n; i++ {
			fd := int(events[i].Fd)
			r.mu.RLock()
			entry := r.entries[fd]
			r.mu.RUnlock()
			if entry != nil {
				r.drain(entry)
			}
		}
	}
}

// fail retires a broken receiver permanently. New sockets use the ordinary
// blocking reader; existing sockets receive an error so their owners can close
// and recreate them instead of waiting forever for a loop that has exited.
func (r *packetReceiverRegistry) fail(err error) {
	r.mu.Lock()
	entries, file := r.entries, r.pollFile
	r.entries = nil
	r.pollFile = nil
	r.started = true
	r.epollFD = -1
	r.mu.Unlock()
	if file != nil {
		_ = file.Close()
	}
	// A handler may unregister itself; never call it with the registry locked.
	for _, entry := range entries {
		r.deliverError(entry, fmt.Errorf("direct UDP receiver stopped: %w", err))
		entry.active.Store(false)
	}
}

func (r *packetReceiverRegistry) drain(entry *directPacketReceiverEntry) {
	for range directPacketReceiverBatchSize {
		if !entry.active.Load() {
			return
		}
		buf, n, sockaddr, err := entry.receive()
		if err != nil {
			if buf != nil {
				pool.Put(buf)
			}
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				return
			}
			r.deliverError(entry, err)
			return
		}

		from, ok := directPacketReceiverAddrPort(sockaddr)
		if !ok {
			pool.Put(buf)
			r.deliverError(entry, fmt.Errorf("unsupported direct UDP peer address %T", sockaddr))
			return
		}
		packet := netproxy.NewReceivedPacket(buf[:n], from, nil, func() {
			pool.Put(buf)
		})
		if !entry.active.Load() || !entry.handler(packet) {
			packet.Release()
		}
		r.receivedSinceYield++
		if r.receivedSinceYield >= directPacketReceiverYieldBudget {
			r.receivedSinceYield = 0
			runtime.Gosched()
		}
	}
}

func (r *packetReceiverRegistry) deliverError(entry *directPacketReceiverEntry, err error) {
	if !entry.active.Load() {
		return
	}
	packet := netproxy.NewReceivedPacket(nil, netip.AddrPort{}, err, nil)
	if !entry.handler(packet) {
		packet.Release()
	}
}

func directPacketReceiverFD(conn *directPacketConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd := -1
	if err := raw.Control(func(rawFD uintptr) {
		fd = int(rawFD)
	}); err != nil {
		return -1, err
	}
	if fd < 0 {
		return -1, fmt.Errorf("invalid direct UDP socket descriptor")
	}
	return fd, nil
}

func directPacketReceiverAddrPort(sockaddr unix.Sockaddr) (netip.AddrPort, bool) {
	switch addr := sockaddr.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(addr.Addr), uint16(addr.Port)), true
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(addr.Addr), uint16(addr.Port)), true
	case *unix.SockaddrUnix:
		// Production sockets are UDP; unnamed unix datagrams are used by
		// tests to inject oversize payloads past this environment's
		// loopback UDP ~1472-byte ceiling.
		return netip.AddrPort{}, true
	case nil:
		// Recvfrom on a connected socket (including SOCK_DGRAM socketpair)
		// reports no peer address.
		return netip.AddrPort{}, true
	default:
		return netip.AddrPort{}, false
	}
}

// receive keeps the original socket alive across the nonblocking peek and recv.
// State is owned exclusively by the shared receive loop; delivery must occur
// after Control returns so handlers can close the socket without deadlocking.
// The cached callback avoids per-packet escaping closure allocations.
func (entry *directPacketReceiverEntry) receive() ([]byte, int, unix.Sockaddr, error) {
	controlErr := entry.raw.Control(entry.receiveCallback)
	buf, n, from, err := entry.receiveBuffer, entry.receiveN, entry.receiveFrom, entry.receiveErr
	entry.receiveBuffer, entry.receiveN, entry.receiveFrom, entry.receiveErr = nil, 0, nil, nil
	if controlErr != nil {
		err = controlErr
	}
	return buf, n, from, err
}

func (entry *directPacketReceiverEntry) receiveProtected(fd uintptr) {
	size, err := directPacketReceiverPeekLen(int(fd), &entry.receivePeek)
	if err != nil {
		entry.receiveErr = err
		return
	}
	if size < directPacketReceiverSmallBufferSize {
		size = directPacketReceiverSmallBufferSize
	}
	if size > directPacketReceiverBufferSize {
		size = directPacketReceiverBufferSize
	}
	entry.receiveBuffer = pool.GetFullCap(size)
	var name unix.RawSockaddrAny
	var nameLen uint32
	n, err := directPacketReceiverRecvfrom(int(fd), entry.receiveBuffer, &name, &nameLen)
	entry.receiveN = n
	entry.receiveErr = err
	if err == nil {
		entry.receiveFrom = directPacketReceiverSockaddr(&name)
	}
}

func directPacketReceiverPeekLen(fd int, scratch *[1]byte) (int, error) {
	n, _, errno := unix.Syscall6(unix.SYS_RECVFROM, uintptr(fd), uintptr(unsafe.Pointer(&scratch[0])), 1,
		unix.MSG_DONTWAIT|unix.MSG_PEEK|unix.MSG_TRUNC, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func directPacketReceiverRecvfrom(fd int, buf []byte, name *unix.RawSockaddrAny, nameLen *uint32) (int, error) {
	*nameLen = unix.SizeofSockaddrAny
	name.Addr.Family = unix.AF_UNSPEC
	n, _, errno := unix.Syscall6(unix.SYS_RECVFROM, uintptr(fd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		unix.MSG_DONTWAIT, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(nameLen)))
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func directPacketReceiverSockaddr(name *unix.RawSockaddrAny) unix.Sockaddr {
	switch name.Addr.Family {
	case unix.AF_INET:
		addr := (*unix.RawSockaddrInet4)(unsafe.Pointer(name))
		b := (*[2]byte)(unsafe.Pointer(&addr.Port))
		return &unix.SockaddrInet4{Port: int(binary.BigEndian.Uint16(b[:])), Addr: addr.Addr}
	case unix.AF_INET6:
		addr := (*unix.RawSockaddrInet6)(unsafe.Pointer(name))
		b := (*[2]byte)(unsafe.Pointer(&addr.Port))
		return &unix.SockaddrInet6{Port: int(binary.BigEndian.Uint16(b[:])), Addr: addr.Addr, ZoneId: addr.Scope_id}
	default:
		return nil
	}
}
