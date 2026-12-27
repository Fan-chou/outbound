//go:build !linux

package direct

import (
	"context"
	"errors"
	"net"
)

var errFlowLabelUnsupported = errors.New("direct: ipv6 flow label unsupported")

func dialUDPWithFlowLabel(
	ctx context.Context,
	network string,
	addr string,
	localAddr *net.UDPAddr,
	mark int,
	flowLabel uint32,
	resolver *net.Resolver,
) (*net.UDPConn, error) {
	return nil, errFlowLabelUnsupported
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
	return nil, errFlowLabelUnsupported
}
