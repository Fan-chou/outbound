//go:build linux

package direct

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"
	"unsafe"

	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/sys/unix"
)

var errFlowLabelUnsupported = errors.New("direct: ipv6 flow label unsupported")

const (
	linuxIPv6FlowLabelMgr  = 32 // IPV6_FLOWLABEL_MGR
	linuxIPv6FlowInfoSend  = 33 // IPV6_FLOWINFO_SEND
	linuxFlowLabelActGet   = 0  // IPV6_FL_A_GET
	linuxFlowLabelShareAny = 255
	linuxFlowLabelCreate   = 1 // IPV6_FL_F_CREATE
	linuxFlowLabelExpires  = 60
)

type linuxIn6FlowLabelReq struct {
	Dst     [16]byte
	Label   [4]byte // __be32
	Action  uint8
	Share   uint8
	Flags   uint16
	Expires uint16
	Linger  uint16
	Pad     uint32
}

type linuxSockaddrIn6 struct {
	Family   uint16
	Port     [2]byte // __be16
	FlowInfo [4]byte // __be32
	Addr     [16]byte
	ScopeID  uint32
}

func registerIPv6FlowLabel(fd int, dstIP [16]byte, label uint32) error {
	var req linuxIn6FlowLabelReq
	req.Dst = dstIP
	binary.BigEndian.PutUint32(req.Label[:], label&ipv6FlowLabelMask)
	req.Action = linuxFlowLabelActGet
	req.Share = linuxFlowLabelShareAny
	req.Flags = linuxFlowLabelCreate
	req.Expires = linuxFlowLabelExpires

	_, _, errno := unix.Syscall6(
		unix.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(unix.IPPROTO_IPV6),
		uintptr(linuxIPv6FlowLabelMgr),
		uintptr(unsafe.Pointer(&req)),
		unsafe.Sizeof(req),
		0,
	)
	if errno != 0 {
		return errno
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, linuxIPv6FlowInfoSend, 1)
}

func connectIPv6WithFlowLabel(fd int, dstIP [16]byte, dstPort uint16, zoneID uint32, flowLabel uint32) error {
	var sa linuxSockaddrIn6
	sa.Family = unix.AF_INET6
	binary.BigEndian.PutUint16(sa.Port[:], dstPort)
	binary.BigEndian.PutUint32(sa.FlowInfo[:], flowLabel&ipv6FlowLabelMask)
	sa.Addr = dstIP
	sa.ScopeID = zoneID

	_, _, errno := unix.Syscall(
		unix.SYS_CONNECT,
		uintptr(fd),
		uintptr(unsafe.Pointer(&sa)),
		unsafe.Sizeof(sa),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func resolveIPv6Target(ctx context.Context, addr string, resolver *net.Resolver) (netip.Addr, uint16, uint32, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}, 0, 0, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return netip.Addr{}, 0, 0, errFlowLabelUnsupported
	}
	var ip netip.Addr
	if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
		ip = parsed
	} else {
		r := resolver
		if r == nil {
			r = net.DefaultResolver
		}
		ips, lookupErr := r.LookupIPAddr(ctx, host)
		if lookupErr != nil {
			return netip.Addr{}, 0, 0, lookupErr
		}
		for _, cand := range ips {
			if addr, ok := netip.AddrFromSlice(cand.IP); ok {
				if addr.Unmap().Is6() {
					ip = addr.WithZone(cand.Zone)
					break
				}
			}
		}
		if !ip.IsValid() {
			return netip.Addr{}, 0, 0, errFlowLabelUnsupported
		}
	}
	ip = ip.Unmap()
	if !ip.Is6() {
		return netip.Addr{}, 0, 0, errFlowLabelUnsupported
	}
	var zoneID uint32
	if zone := ip.Zone(); zone != "" {
		if iface, err := net.InterfaceByName(zone); err == nil {
			zoneID = uint32(iface.Index)
		} else if idx, err := strconv.ParseUint(zone, 10, 32); err == nil {
			zoneID = uint32(idx)
		}
	}
	return ip, uint16(port), zoneID, nil
}

func bindLocalIPv6(fd int, ip net.IP, port int, zone string) error {
	var sa unix.SockaddrInet6
	sa.Port = port
	if ip != nil && !ip.IsUnspecified() {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok || !addr.Unmap().Is6() {
			return errFlowLabelUnsupported
		}
		sa.Addr = addr.Unmap().As16()
	}
	if zone != "" {
		if iface, err := net.InterfaceByName(zone); err == nil {
			sa.ZoneId = uint32(iface.Index)
		} else if idx, err := strconv.ParseUint(zone, 10, 32); err == nil {
			sa.ZoneId = uint32(idx)
		}
	}
	return unix.Bind(fd, &sa)
}

func dialUDPWithFlowLabel(
	ctx context.Context,
	network string,
	addr string,
	localAddr *net.UDPAddr,
	mark int,
	flowLabel uint32,
	resolver *net.Resolver,
) (*net.UDPConn, error) {
	if flowLabel&ipv6FlowLabelMask == 0 || network == "udp4" {
		return nil, errFlowLabelUnsupported
	}
	dstIP, dstPort, zoneID, err := resolveIPv6Target(ctx, addr, resolver)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return nil, errFlowLabelUnsupported
	}
	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = unix.Close(fd)
		}
	}()
	if mark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
			return nil, err
		}
	}
	if localAddr != nil {
		if err := bindLocalIPv6(fd, localAddr.IP, localAddr.Port, localAddr.Zone); err != nil {
			return nil, err
		}
	}
	if err := registerIPv6FlowLabel(fd, dstIP.As16(), flowLabel); err != nil {
		return nil, errFlowLabelUnsupported
	}
	if err := connectIPv6WithFlowLabel(fd, dstIP.As16(), dstPort, zoneID, flowLabel); err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "udp-flowlabel")
	closeOnErr = false
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		return nil, err
	}
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, errFlowLabelUnsupported
	}
	return udpConn, nil
}

func dialTCPWithFlowLabel(
	ctx context.Context,
	network string,
	addr string,
	localAddr *net.TCPAddr,
	mark int,
	tcpMaxSeg int,
	flowLabel uint32,
	resolver *net.Resolver,
) (net.Conn, error) {
	if flowLabel&ipv6FlowLabelMask == 0 || network == "tcp4" {
		return nil, errFlowLabelUnsupported
	}
	if err := netproxy.ValidateTCPMaxSeg(tcpMaxSeg); err != nil {
		return nil, err
	}
	dstIP, dstPort, zoneID, err := resolveIPv6Target(ctx, addr, resolver)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, errFlowLabelUnsupported
	}
	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = unix.Close(fd)
		}
	}()
	if mark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
			return nil, err
		}
	}
	if tcpMaxSeg != 0 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG, tcpMaxSeg); err != nil {
			return nil, err
		}
	}
	if localAddr != nil {
		if err := bindLocalIPv6(fd, localAddr.IP, localAddr.Port, localAddr.Zone); err != nil {
			return nil, err
		}
	}
	if err := registerIPv6FlowLabel(fd, dstIP.As16(), flowLabel); err != nil {
		return nil, errFlowLabelUnsupported
	}
	err = connectIPv6WithFlowLabel(fd, dstIP.As16(), dstPort, zoneID, flowLabel)
	if err != nil && !errors.Is(err, unix.EINPROGRESS) {
		return nil, err
	}
	if errors.Is(err, unix.EINPROGRESS) {
		if err := waitConnectReady(ctx, fd); err != nil {
			return nil, err
		}
	}
	file := os.NewFile(uintptr(fd), "tcp-flowlabel")
	closeOnErr = false
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func waitConnectReady(ctx context.Context, fd int) error {
	pollFds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		timeoutMs := 50
		if deadline, ok := ctx.Deadline(); ok {
			rem := time.Until(deadline)
			if rem <= 0 {
				return context.DeadlineExceeded
			}
			remMs := int(rem.Milliseconds())
			if remMs < 1 {
				remMs = 1
			}
			if remMs < timeoutMs {
				timeoutMs = remMs
			}
		}
		n, err := unix.Poll(pollFds, timeoutMs)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		soErr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil {
			return err
		}
		if soErr != 0 {
			return unix.Errno(soErr)
		}
		return nil
	}
}
