//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type afHandle struct {
	fd    int
	buf   []byte
	drops uint64
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// openCapture opens an AF_PACKET socket. The filter is attached before the
// socket is bound, so no unfiltered packet is ever queued.
func openCapture(iface string, filter []bpf.RawInstruction) (capHandle, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err == unix.EPERM || err == unix.EACCES {
		return nil, errCapPermission
	} else if err != nil {
		return nil, fmt.Errorf("open packet socket: %w", err)
	}
	fail := func(what string, err error) (capHandle, error) {
		unix.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	f := make([]unix.SockFilter, len(filter))
	for i, r := range filter {
		f[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}); err != nil {
		return fail("install filter", err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 500000}); err != nil {
		return fail("set read timeout", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		return fail("attach to "+iface, err)
	}
	return &afHandle{fd: fd, buf: make([]byte, 2048)}, nil
}

func (h *afHandle) Read(fn func(ts time.Time, orig int, data []byte)) error {
	n, _, err := unix.Recvfrom(h.fd, h.buf, 0)
	if err != nil {
		if err == unix.EAGAIN || err == unix.EINTR {
			return nil
		}
		return err
	}
	// The filter trims the packet to the snap length; recover the wire length
	// from the IPv4 header.
	orig := n
	if n >= 18 && binary.BigEndian.Uint16(h.buf[12:]) == 0x0800 {
		orig = 14 + int(binary.BigEndian.Uint16(h.buf[16:]))
	}
	fn(time.Now(), orig, h.buf[:n])
	return nil
}

func (h *afHandle) Drops() uint64 {
	// The kernel resets this counter on each read, so accumulate.
	if st, err := unix.GetsockoptTpacketStats(h.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err == nil {
		h.drops += uint64(st.Drops)
	}
	return h.drops
}

func (h *afHandle) Close() { unix.Close(h.fd) }
