package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"unicode/utf16"
)

// smb speaks just enough Windows file sharing that the visitor introduces itself: a
// computer connecting to a share sends its name, domain and username. The proof of the
// password that comes with them could be cracked, so it is not kept.
func smb(c net.Conn, v *visit) {
	for range 8 {
		var size [4]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(size[:])
		if size[0] != 0 || n < 32 || n > 64<<10 {
			return
		}
		m := make([]byte, n)
		if _, err := io.ReadFull(c, m); err != nil {
			return
		}
		if bytes.HasPrefix(m, []byte("\xffSMB")) { // the old version: offer the new one
			v.clue("software", "asked for the old, unsafe version of file sharing (SMB 1)")
			if !bytes.Contains(m, []byte("SMB 2.")) {
				return
			}
			smbReply(c, make([]byte, 64), 0, 0, smbHello(0x02ff))
			continue
		}
		if !bytes.HasPrefix(m, []byte("\xfeSMB")) || n < 64+36 {
			return
		}
		switch binary.LittleEndian.Uint16(m[12:]) {
		case 0:
			smbReply(c, m, 0, 0, smbHello(smbVersion(m[64:])))
		case 1:
			at := bytes.Index(m, []byte("NTLMSSP\x00"))
			if at < 0 || len(m) < at+12 {
				return
			}
			if binary.LittleEndian.Uint32(m[at+8:]) == 1 {
				token := der(0xa1, der(0x30, der(0xa0, []byte{0x0a, 1, 1}), der(0xa1, ntlmOID), der(0xa2, der(0x04, ntlmChallenge()))))
				smbReply(c, m, 1, 0xc0000016, smbSession(token)) // "go on"
				continue
			}
			domain, user, computer := ntlmNames(m[at:])
			v.l.Info("login", "remote", v.remote, "client", v.trap, "user", cut(user))
			v.clue("computer name", computer)
			v.clue("domain", domain)
			smbReply(c, m, 1, 0xc000006d, smbSession(nil)) // "wrong password"
		default:
			return
		}
	}
}

var ntlmOID = []byte{0x06, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10}

func der(tag byte, parts ...[]byte) []byte {
	body := slices.Concat(parts...)
	if n := len(body); n > 127 {
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, body...)
	}
	return append([]byte{tag, byte(len(body))}, body...)
}

func smbVersion(body []byte) uint16 {
	best := uint16(0x0210)
	for i := range int(binary.LittleEndian.Uint16(body[2:])) {
		if 36+i*2+2 > len(body) {
			break
		}
		// 3.1.1 needs more of the protocol, so take the newest below it.
		if d := binary.LittleEndian.Uint16(body[36+i*2:]); i == 0 || d > best && d < 0x0311 {
			best = d
		}
	}
	return best
}

func smbHello(version uint16) []byte {
	token := der(0x60, []byte{0x06, 6, 0x2b, 6, 1, 5, 5, 2}, der(0xa0, der(0x30, der(0xa0, der(0x30, ntlmOID)))))
	b := make([]byte, 64, 64+len(token))
	le := binary.LittleEndian
	le.PutUint16(b, 65)
	le.PutUint16(b[2:], 1)
	le.PutUint16(b[4:], version)
	copy(b[8:], "home-server-0001")
	for i := 28; i < 40; i += 4 {
		le.PutUint32(b[i:], 65536)
	}
	le.PutUint16(b[56:], 128)
	le.PutUint16(b[58:], uint16(len(token)))
	return append(b, token...)
}

func smbSession(token []byte) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint16(b, 9)
	binary.LittleEndian.PutUint16(b[4:], 72)
	binary.LittleEndian.PutUint16(b[6:], uint16(len(token)))
	return append(b, token...)
}

func smbReply(w io.Writer, request []byte, command uint16, status uint32, body []byte) {
	h := make([]byte, 64)
	le := binary.LittleEndian
	copy(h, "\xfeSMB")
	le.PutUint16(h[4:], 64)
	le.PutUint32(h[8:], status)
	le.PutUint16(h[12:], command)
	le.PutUint16(h[14:], 1)
	le.PutUint32(h[16:], 1)
	copy(h[24:40], request[24:40]) // message and process
	le.PutUint64(h[40:], 0x1001)
	out := binary.BigEndian.AppendUint32(nil, uint32(len(h)+len(body)))
	w.Write(slices.Concat(out, h, body))
}

func wide(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func ntlmChallenge() []byte {
	le := binary.LittleEndian
	name := wide("SERVER")
	var info []byte
	for _, id := range []uint16{2, 1} { // domain and computer
		info = le.AppendUint16(info, id)
		info = le.AppendUint16(info, uint16(len(name)))
		info = append(info, name...)
	}
	info = append(info, 0, 0, 0, 0)
	b := make([]byte, 56)
	copy(b, "NTLMSSP\x00")
	le.PutUint32(b[8:], 2)
	le.PutUint16(b[12:], uint16(len(name)))
	le.PutUint16(b[14:], uint16(len(name)))
	le.PutUint32(b[16:], 56)
	le.PutUint32(b[20:], 0xe28a8215)
	copy(b[24:], "homelure") // not random, and no matter: the answer is thrown away
	le.PutUint16(b[40:], uint16(len(info)))
	le.PutUint16(b[42:], uint16(len(info)))
	le.PutUint32(b[44:], uint32(56+len(name)))
	copy(b[48:], []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15})
	return slices.Concat(b, name, info)
}

func ntlmNames(m []byte) (domain, user, computer string) {
	field := func(at int) string {
		if at+8 > len(m) {
			return ""
		}
		n, from := int(binary.LittleEndian.Uint16(m[at:])), int(binary.LittleEndian.Uint32(m[at+4:]))
		if from > len(m) || from+n > len(m) {
			return ""
		}
		var u []uint16
		for i := from; i+1 < from+n; i += 2 {
			u = append(u, binary.LittleEndian.Uint16(m[i:]))
		}
		return strings.TrimSpace(string(utf16.Decode(u)))
	}
	return field(28), field(36), field(44)
}
