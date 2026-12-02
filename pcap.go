package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// Packet is one captured frame: an Ethernet header onward, usually truncated
// to the capture snap length. Orig is the length on the wire.
type Packet struct {
	TS   time.Time
	Orig int
	Data []byte
}

// aboutOurs reports whether an ICMP error quotes one of pingocchio's own
// packets: a ping, a probe sent from the reserved source ports, or a
// traceroute probe. An error about any other program's traffic is none of
// its business, and the packet it quotes names where that program was talking.
func (k *pkt) aboutOurs() bool {
	switch k.inProto {
	case 1:
		return true
	case 6:
		return k.inSport >= probeTCPBase && k.inSport < probeUDPBase
	case 17:
		return (k.inSport >= probeUDPBase && k.inSport <= probePortEnd) || (k.inDport >= 33434 && k.inDport <= 33600)
	}
	return false
}

// foreignError reports whether a raw packet is an ICMP error about some
// other program's traffic.
func foreignError(p Packet) bool {
	k, ok := decode(p)
	return ok && k.proto == 1 && k.inner && !k.aboutOurs()
}

// headersOnly cuts a TCP packet down to its headers. The analysis reads
// nothing past them, so the ring and every saved capture hold none of the
// payload, encrypted or not, and a capture takes about half the space.
func headersOnly(d []byte) []byte {
	if len(d) < 34 {
		return d
	}
	off, et := 14, be16(d[12:])
	if et == 0x8100 && len(d) >= 38 {
		off, et = 18, be16(d[16:])
	}
	if et != 0x0800 || len(d) < off+20 {
		return d
	}
	ihl := int(d[off]&0x0f) * 4
	if d[off]>>4 != 4 || ihl < 20 || d[off+9] != 6 || len(d) < off+ihl+20 {
		return d
	}
	if end := off + ihl + int(d[off+ihl+12]>>4)*4; end >= off+ihl+20 && end < len(d) {
		return d[:end]
	}
	return d
}

// writePcap writes classic pcap (microsecond timestamps, Ethernet link type),
// the format every packet tool opens.
func writePcap(w io.Writer, pkts []Packet, snap int) error {
	le := binary.LittleEndian
	bw := bufio.NewWriter(w)
	hdr := make([]byte, 24)
	le.PutUint32(hdr[0:], 0xa1b2c3d4)
	le.PutUint16(hdr[4:], 2)
	le.PutUint16(hdr[6:], 4)
	le.PutUint32(hdr[16:], uint32(snap))
	le.PutUint32(hdr[20:], 1) // LINKTYPE_ETHERNET
	bw.Write(hdr)
	rec := make([]byte, 16)
	for _, p := range pkts {
		le.PutUint32(rec[0:], uint32(p.TS.Unix()))
		le.PutUint32(rec[4:], uint32(p.TS.Nanosecond()/1000))
		le.PutUint32(rec[8:], uint32(len(p.Data)))
		le.PutUint32(rec[12:], uint32(max(p.Orig, len(p.Data))))
		bw.Write(rec)
		bw.Write(p.Data)
	}
	return bw.Flush()
}

func readPcap(r io.Reader) ([]Packet, error) {
	br := bufio.NewReader(r)
	hdr := make([]byte, 24)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, fmt.Errorf("not a pcap file: %w", err)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	nano := false
	switch binary.LittleEndian.Uint32(hdr) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		nano = true
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	case 0x4d3cb2a1:
		bo, nano = binary.BigEndian, true
	case 0x0a0d0d0a:
		return nil, errors.New("pcapng files are not supported; save as classic pcap (Wireshark: File > Save As > Wireshark/tcpdump pcap)")
	default:
		return nil, errors.New("not a pcap file")
	}
	if lt := bo.Uint32(hdr[20:]); lt != 1 {
		return nil, fmt.Errorf("unsupported link type %d (only Ethernet captures are supported)", lt)
	}
	var out []Packet
	rec := make([]byte, 16)
	for {
		if _, err := io.ReadFull(br, rec); err != nil {
			if err == io.EOF {
				return out, nil
			}
			return out, fmt.Errorf("truncated pcap: %w", err)
		}
		incl := bo.Uint32(rec[8:])
		if incl > 1<<18 {
			return out, errors.New("corrupt pcap record")
		}
		data := make([]byte, incl)
		if _, err := io.ReadFull(br, data); err != nil {
			return out, fmt.Errorf("truncated pcap: %w", err)
		}
		frac := int64(bo.Uint32(rec[4:]))
		if !nano {
			frac *= 1000
		}
		out = append(out, Packet{TS: time.Unix(int64(bo.Uint32(rec[0:])), frac), Orig: int(bo.Uint32(rec[12:])), Data: data})
	}
}

const (
	tcpFIN = 1
	tcpSYN = 2
	tcpRST = 4
	tcpACK = 16
)

// pkt is the decoded view of a frame: only the header fields the analysis uses.
type pkt struct {
	ts       time.Time
	src, dst [4]byte
	proto    uint8
	ttl      uint8
	ecn      uint8
	frag     bool
	l4       bool // transport header was present and parsed

	sport, dport uint16
	seq, ack     uint32
	flags        uint8
	win          uint16
	plen         int // TCP payload length, from the IP total length
	mss          uint16
	hasTS        bool // TCP timestamp option present
	tsval, tsecr uint32

	dns      bool
	dnsID    uint16
	dnsResp  bool
	dnsRcode uint8
	dnsName  string

	icmpType, icmpCode uint8
	icmpID, icmpSeq    uint16
	icmpMTU            uint16
	inner              bool // an ICMP error quoting the packet that caused it
	inDst              [4]byte
	inProto            uint8
	inSport, inDport   uint16
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func decode(p Packet) (pkt, bool) {
	var k pkt
	d := p.Data
	if len(d) < 14 {
		return k, false
	}
	off, et := 14, be16(d[12:])
	if et == 0x8100 && len(d) >= 18 { // 802.1Q tag
		off, et = 18, be16(d[16:])
	}
	if et != 0x0800 || len(d) < off+20 {
		return k, false
	}
	ip := d[off:]
	ihl := int(ip[0]&0x0f) * 4
	if ip[0]>>4 != 4 || ihl < 20 || len(ip) < ihl {
		return k, false
	}
	k.ts = p.TS
	k.ecn = ip[1] & 3
	ipLen := int(be16(ip[2:]))
	fo := be16(ip[6:])
	k.frag = fo&0x3fff != 0
	k.ttl, k.proto = ip[8], ip[9]
	copy(k.src[:], ip[12:16])
	copy(k.dst[:], ip[16:20])
	if fo&0x1fff != 0 { // not the first fragment: no transport header
		return k, true
	}
	l4 := ip[ihl:]
	switch k.proto {
	case 6:
		if len(l4) < 20 {
			return k, true
		}
		k.l4 = true
		k.sport, k.dport = be16(l4[0:]), be16(l4[2:])
		k.seq, k.ack = binary.BigEndian.Uint32(l4[4:]), binary.BigEndian.Uint32(l4[8:])
		doff := int(l4[12]>>4) * 4
		k.flags, k.win = l4[13], be16(l4[14:])
		if k.plen = ipLen - ihl - doff; k.plen < 0 {
			k.plen = 0
		}
		for i := 20; i+1 < doff && i+1 < len(l4); {
			kind := l4[i]
			if kind == 0 {
				break
			}
			if kind == 1 {
				i++
				continue
			}
			n := int(l4[i+1])
			if n < 2 {
				break
			}
			if kind == 2 && n == 4 && i+4 <= len(l4) {
				k.mss = be16(l4[i+2:])
			}
			if kind == 8 && n == 10 && i+10 <= len(l4) {
				k.hasTS = true
				k.tsval, k.tsecr = binary.BigEndian.Uint32(l4[i+2:]), binary.BigEndian.Uint32(l4[i+6:])
			}
			i += n
		}
	case 17:
		if len(l4) < 8 {
			return k, true
		}
		k.l4 = true
		k.sport, k.dport = be16(l4[0:]), be16(l4[2:])
		if q := l4[8:]; (k.sport == 53 || k.dport == 53) && len(q) >= 12 {
			k.dns = true
			k.dnsID = be16(q[0:])
			k.dnsResp = q[2]&0x80 != 0
			k.dnsRcode = q[3] & 0x0f
			if be16(q[4:]) > 0 {
				k.dnsName = dnsName(q[12:])
			}
		}
	case 1:
		if len(l4) < 8 {
			return k, true
		}
		k.l4 = true
		k.icmpType, k.icmpCode = l4[0], l4[1]
		k.icmpID, k.icmpSeq = be16(l4[4:]), be16(l4[6:])
		switch k.icmpType {
		case 3, 4, 5, 11, 12: // errors quote the offending packet
			if k.icmpType == 3 && k.icmpCode == 4 {
				k.icmpMTU = be16(l4[6:])
			}
			if in := l4[8:]; len(in) >= 20 {
				k.inner = true
				k.inProto = in[9]
				copy(k.inDst[:], in[16:20])
				if h := int(in[0]&0x0f) * 4; len(in) >= h+4 && (k.inProto == 6 || k.inProto == 17) {
					k.inSport, k.inDport = be16(in[h:]), be16(in[h+2:])
				}
			}
		}
	}
	return k, true
}

// dnsName reads the first question name; captures are truncated, so it stops
// quietly at the end of the data.
func dnsName(b []byte) string {
	out := make([]byte, 0, 64)
	for i := 0; i < len(b); {
		n := int(b[i])
		if n == 0 || n&0xc0 != 0 || i+1+n > len(b) {
			break
		}
		if len(out) > 0 {
			out = append(out, '.')
		}
		out = append(out, b[i+1:i+1+n]...)
		i += 1 + n
	}
	return string(out)
}
