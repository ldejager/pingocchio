//go:build darwin

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"

	"golang.org/x/net/bpf"
)

type bpfHandle struct {
	fd  int
	buf []byte
}

// openCapture opens a BPF device read-only (capture needs no write access),
// attaches it to the interface and installs the filter.
func openCapture(iface string, filter []bpf.RawInstruction) (capHandle, error) {
	fd := -1
	for i := 0; i < 256; i++ {
		f, err := syscall.Open(fmt.Sprintf("/dev/bpf%d", i), syscall.O_RDONLY, 0)
		if err == nil {
			fd = f
			break
		}
		if err == syscall.EBUSY {
			continue
		}
		if err == syscall.EACCES || err == syscall.EPERM {
			return nil, errCapPermission
		}
		return nil, fmt.Errorf("open bpf device: %w", err)
	}
	if fd < 0 {
		return nil, errors.New("every bpf device is in use")
	}
	fail := func(what string, err error) (capHandle, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if _, err := syscall.SetBpfBuflen(fd, 1<<20); err != nil {
		return fail("set capture buffer", err)
	}
	if err := syscall.SetBpfInterface(fd, iface); err != nil {
		return fail("attach to "+iface, err)
	}
	if dl, err := syscall.BpfDatalink(fd); err != nil {
		return fail("read link type", err)
	} else if dl != syscall.DLT_EN10MB {
		return fail("attach to "+iface, fmt.Errorf("unsupported link type %d (VPN or tunnel interface?)", dl))
	}
	insns := make([]syscall.BpfInsn, len(filter))
	for i, r := range filter {
		insns[i] = syscall.BpfInsn{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := syscall.SetBpf(fd, insns); err != nil {
		return fail("install filter", err)
	}
	if err := syscall.SetBpfTimeout(fd, &syscall.Timeval{Usec: 500000}); err != nil {
		return fail("set read timeout", err)
	}
	n, err := syscall.BpfBuflen(fd)
	if err != nil {
		return fail("read buffer size", err)
	}
	return &bpfHandle{fd: fd, buf: make([]byte, n)}, nil
}

func (h *bpfHandle) Read(fn func(ts time.Time, orig int, data []byte)) error {
	n, err := syscall.Read(h.fd, h.buf)
	if err != nil {
		if err == syscall.EINTR || err == syscall.EAGAIN {
			return nil
		}
		return err
	}
	// The buffer holds a run of records: an 18-byte bpf_hdr (32-bit seconds
	// and microseconds, captured length, wire length, header length), the
	// packet, then padding to a 4-byte boundary.
	le := binary.LittleEndian
	b := h.buf[:n]
	for len(b) >= 18 {
		caplen, datalen, hdrlen := int(le.Uint32(b[8:])), int(le.Uint32(b[12:])), int(le.Uint16(b[16:]))
		if hdrlen < 18 || hdrlen+caplen > len(b) {
			break
		}
		fn(time.Unix(int64(le.Uint32(b[0:])), int64(le.Uint32(b[4:]))*1000), datalen, b[hdrlen:hdrlen+caplen])
		adv := (hdrlen + caplen + 3) &^ 3
		if adv >= len(b) {
			break
		}
		b = b[adv:]
	}
	return nil
}

func (h *bpfHandle) Drops() uint64 {
	st, err := syscall.BpfStats(h.fd)
	if err != nil {
		return 0
	}
	return uint64(st.Drop)
}

func (h *bpfHandle) Close() { syscall.Close(h.fd) }
