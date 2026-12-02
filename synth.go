package main

import (
	"encoding/binary"
	"net"
	"time"
)

// Synthetic packet builders. The tests use them to check the analysis against
// known scenarios, and the demo uses them to produce realistic captures.

func ip4(s string) (a [4]byte) {
	copy(a[:], net.ParseIP(s).To4())
	return a
}

// frame wraps a transport header in IPv4 and Ethernet. payload is the number
// of data bytes the packet carried on the wire; like a real capture, the data
// itself is not kept.
func frame(ts time.Time, src, dst [4]byte, proto, ttl uint8, l4 []byte, payload int) Packet {
	b := make([]byte, 34+len(l4))
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)+payload))
	ip[8], ip[9] = ttl, proto
	copy(ip[12:], src[:])
	copy(ip[16:], dst[:])
	copy(b[34:], l4)
	return Packet{TS: ts, Orig: len(b) + payload, Data: b}
}

func synTCP(ts time.Time, src, dst [4]byte, sport, dport uint16, seq, ack uint32, flags uint8, payload int, ttl uint8, mss uint16) Packet {
	n := 20
	if mss > 0 {
		n = 24
	}
	h := make([]byte, n)
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint32(h[4:], seq)
	binary.BigEndian.PutUint32(h[8:], ack)
	h[12] = uint8(n/4) << 4
	h[13] = flags
	binary.BigEndian.PutUint16(h[14:], 65535)
	if mss > 0 {
		h[20], h[21] = 2, 4
		binary.BigEndian.PutUint16(h[22:], mss)
	}
	return frame(ts, src, dst, 6, ttl, h, payload)
}

func synDNS(ts time.Time, src, dst [4]byte, sport, dport, id uint16, resp bool, rcode uint8, name string) Packet {
	q := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(q[0:], id)
	if resp {
		q[2] = 0x80
	}
	q[3] = rcode
	q[5] = 1
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			q = append(q, byte(i-start))
			q = append(q, name[start:i]...)
			start = i + 1
		}
	}
	q = append(q, 0, 0, 1, 0, 1)
	h := make([]byte, 8, 8+len(q))
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(q)))
	return frame(ts, src, dst, 17, 60, append(h, q...), 0)
}

func synEcho(ts time.Time, src, dst [4]byte, reply bool, id, seq uint16, ttl uint8) Packet {
	h := make([]byte, 8)
	if !reply {
		h[0] = 8
	}
	binary.BigEndian.PutUint16(h[4:], id)
	binary.BigEndian.PutUint16(h[6:], seq)
	return frame(ts, src, dst, 1, ttl, h, 16)
}

// synICMPErr builds an ICMP error from a router, quoting a packet this
// computer sent to aboutDst.
func synICMPErr(ts time.Time, from, to [4]byte, typ, code uint8, mtu uint16, aboutDst [4]byte, aboutProto uint8, aboutDport uint16) Packet {
	return synICMPErrFrom(ts, from, to, typ, code, mtu, aboutDst, aboutProto, 20001, aboutDport)
}

// synICMPErrFrom is synICMPErr with the quoted packet's source port given,
// which is what tells one of this tool's probes from another program's traffic.
func synICMPErrFrom(ts time.Time, from, to [4]byte, typ, code uint8, mtu uint16, aboutDst [4]byte, aboutProto uint8, aboutSport, aboutDport uint16) Packet {
	h := make([]byte, 8+28)
	h[0], h[1] = typ, code
	binary.BigEndian.PutUint16(h[6:], mtu)
	in := h[8:]
	in[0], in[9] = 0x45, aboutProto
	copy(in[12:], to[:])
	copy(in[16:], aboutDst[:])
	binary.BigEndian.PutUint16(in[20:], aboutSport)
	binary.BigEndian.PutUint16(in[22:], aboutDport)
	return frame(ts, from, to, 1, 250, h, 0)
}
