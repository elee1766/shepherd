package lifecycle

import (
	"context"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ReusePortControl is a net.ListenConfig.Control callback that enables
// SO_REUSEADDR and SO_REUSEPORT on newly created TCP and UDP sockets.
func ReusePortControl(network, address string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
			sockErr = fmt.Errorf("setsockopt SO_REUSEADDR: %w", e)
			return
		}
		if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); e != nil {
			sockErr = fmt.Errorf("setsockopt SO_REUSEPORT: %w", e)
			return
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

// ListenTCPWithReusePort binds a TCP listener with SO_REUSEADDR + SO_REUSEPORT.
func ListenTCPWithReusePort(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: ReusePortControl}
	return lc.Listen(ctx, "tcp", addr)
}

// ListenUDPWithReusePort binds a UDP PacketConn with SO_REUSEADDR + SO_REUSEPORT.
func ListenUDPWithReusePort(ctx context.Context, addr string) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: ReusePortControl}
	return lc.ListenPacket(ctx, "udp", addr)
}

type filer interface {
	File() (*os.File, error)
}

func dupSocketFile(v any) (*os.File, error) {
	f, ok := v.(filer)
	if !ok {
		return nil, fmt.Errorf("socket %T does not support File()", v)
	}
	return f.File()
}

// SendFDs transfers open file descriptors alongside metadata bytes over a Unix domain socket
// using SCM_RIGHTS ancillary data.
func SendFDs(conn *net.UnixConn, files []*os.File, meta []byte) error {
	if len(meta) == 0 {
		meta = []byte{0}
	}
	fds := make([]int, len(files))
	for i, f := range files {
		fds[i] = int(f.Fd())
	}
	oob := unix.UnixRights(fds...)
	_, _, err := conn.WriteMsgUnix(meta, oob, nil)
	return err
}

// RecvFDs receives file descriptors and metadata bytes sent via SendFDs over a Unix domain socket.
func RecvFDs(conn *net.UnixConn, maxFDs int) ([]*os.File, []byte, error) {
	if maxFDs <= 0 {
		maxFDs = 16
	}
	buf := make([]byte, 64*1024)
	oob := make([]byte, unix.CmsgSpace(maxFDs*4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, nil, err
	}
	scms, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, nil, fmt.Errorf("parse control message: %w", err)
	}
	var files []*os.File
	for _, scm := range scms {
		fds, err := unix.ParseUnixRights(&scm)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), fmt.Sprintf("inherited-fd-%d", fd)))
		}
	}
	return files, buf[:n], nil
}
