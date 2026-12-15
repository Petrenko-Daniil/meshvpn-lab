package mesh

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"

	M "github.com/sagernet/sing/common/metadata"

	"meshvpn.local/lab/spikes/s10meshoutbound/pathsel"
)

// socketDialer is the root of a path: the first hop's `detour` points to it,
// so every outer socket of the path is opened here. It owns the socket, which
// gives mesh the file descriptor (TCP_INFO) and the ability to close it.
//
// It implements adapter.Outbound only so that the stock DetourDialer accepts
// it; it is never registered in the box's OutboundManager.
type socketDialer struct {
	tag  string
	path *meshPath
	base N.Dialer // dialer.New(...) built from the first hop's own dial options
	ids  *atomic.Uint64
}

func (d *socketDialer) Type() string           { return "mesh-socket" }
func (d *socketDialer) Tag() string            { return d.tag }
func (d *socketDialer) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (d *socketDialer) Dependencies() []string { return nil }

func (d *socketDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.base.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	raw := rawConnOf(conn)
	sc := &socketConn{Conn: conn, id: pathsel.SocketID(d.ids.Add(1)), raw: raw, path: d.path}
	d.path.addSocket(sc)
	if rec := dialRecordFrom(ctx); rec != nil {
		rec.add(sc)
	}
	return sc, nil
}

func (d *socketDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.base.ListenPacket(ctx, destination)
}

var _ adapter.Outbound = (*socketDialer)(nil)

// socketConn is an outer socket of a path.
type socketConn struct {
	net.Conn
	id        pathsel.SocketID
	raw       syscall.RawConn // nil if the conn is not a kernel socket
	path      *meshPath
	closeOnce sync.Once
}

func (c *socketConn) Close() error {
	c.closeOnce.Do(func() { c.path.removeSocket(c) })
	return c.Conn.Close()
}

// Upstream lets sing's helpers unwrap to the real socket (keeps splice etc.).
func (c *socketConn) Upstream() any { return c.Conn }

// rawConnOf finds the kernel socket under sing's wrappers.
func rawConnOf(conn net.Conn) syscall.RawConn {
	var cur any = conn
	for i := 0; i < 8 && cur != nil; i++ {
		if sc, ok := cur.(syscall.Conn); ok {
			if raw, err := sc.SyscallConn(); err == nil {
				return raw
			}
		}
		u, ok := cur.(interface{ Upstream() any })
		if !ok {
			return nil
		}
		cur = u.Upstream()
	}
	return nil
}

// dialRecord collects the sockets opened while dialing one app connection,
// so that the connection can be mapped to its outer socket (when the
// transport does not multiplex).
type dialRecord struct {
	mu      sync.Mutex
	sockets []*socketConn
}

func (r *dialRecord) add(s *socketConn) {
	r.mu.Lock()
	r.sockets = append(r.sockets, s)
	r.mu.Unlock()
}

type dialRecordKey struct{}

func withDialRecord(ctx context.Context, r *dialRecord) context.Context {
	return context.WithValue(ctx, dialRecordKey{}, r)
}

func dialRecordFrom(ctx context.Context) *dialRecord {
	r, _ := ctx.Value(dialRecordKey{}).(*dialRecord)
	return r
}
