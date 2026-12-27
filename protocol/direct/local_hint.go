package direct

import (
	"context"
	"net/netip"
)

const ipv6FlowLabelMask uint32 = 0xfffff

// LocalDialHint carries optional per-dial local source binding and IPv6 flow
// label hints through context so upper layers (such as ECMP path selection) can
// steer outgoing sockets without changing Dialer signatures.
type LocalDialHint struct {
	LocalAddrPort netip.AddrPort
	// IPv6FlowLabel holds a 20-bit IPv6 flow label in [1, 0xfffff].
	// Zero preserves the kernel default.
	IPv6FlowLabel uint32
}

type localDialHintContextKey struct{}

// WithLocalAddrPort returns a context instructing direct dials to bind the
// given local address and port. Invalid values are ignored.
func WithLocalAddrPort(ctx context.Context, ap netip.AddrPort) context.Context {
	if !ap.IsValid() {
		return ctx
	}
	return WithLocalDialHint(ctx, LocalDialHint{LocalAddrPort: ap})
}

// WithLocalDialHint returns a context carrying hint for direct dials. The IPv6
// flow label is masked to 20 bits. Empty/invalid hints leave ctx unchanged.
func WithLocalDialHint(ctx context.Context, hint LocalDialHint) context.Context {
	hint.IPv6FlowLabel &= ipv6FlowLabelMask
	if hint.LocalAddrPort.IsValid() {
		hint.LocalAddrPort = netip.AddrPortFrom(hint.LocalAddrPort.Addr().Unmap(), hint.LocalAddrPort.Port())
	}
	if !hint.LocalAddrPort.IsValid() && hint.IPv6FlowLabel == 0 {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, localDialHintContextKey{}, hint)
}

// LocalDialHintFromContext extracts a LocalDialHint from ctx, if present.
func LocalDialHintFromContext(ctx context.Context) (LocalDialHint, bool) {
	if ctx == nil {
		return LocalDialHint{}, false
	}
	hint, ok := ctx.Value(localDialHintContextKey{}).(LocalDialHint)
	if !ok {
		return LocalDialHint{}, false
	}
	hint.IPv6FlowLabel &= ipv6FlowLabelMask
	if !hint.LocalAddrPort.IsValid() && hint.IPv6FlowLabel == 0 {
		return LocalDialHint{}, false
	}
	return hint, true
}
