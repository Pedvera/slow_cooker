package bait

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
)

// Blob is a huge file that is computed at any offset and never stored,
// so resumed downloads continue with matching bytes.
type Blob struct {
	Size int64
	fill func(p []byte, off int64)
}

func (b *Blob) ReadAt(p []byte, off int64) (int, error) {
	if off >= b.Size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), b.Size-off))
	b.fill(p[:n], off)
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func NewBlob(name string, key string) *Blob {
	size := int64(4_700_000_000) + int64(len(name))*1_310_721
	if strings.HasSuffix(name, ".sql") {
		return &Blob{size, fillSQL}
	}
	if strings.HasSuffix(name, ".log") {
		return &Blob{size, fillLog}
	}
	var seed [16]byte
	copy(seed[:], key)
	block, _ := aes.NewCipher(seed[:]) // a 16 byte key is always valid
	header := zipHeader()
	if strings.HasSuffix(name, "gz") {
		header = []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}
	}
	if strings.HasSuffix(name, ".db") {
		header = []byte("SQLite format 3\x00")
	}
	return &Blob{size, func(p []byte, off int64) {
		clear(p)
		var iv [16]byte
		binary.BigEndian.PutUint64(iv[8:], uint64(off/16))
		stream := cipher.NewCTR(block, iv[:])
		var skip [16]byte
		stream.XORKeyStream(skip[:off%16], skip[:off%16])
		stream.XORKeyStream(p, p)
		if off < int64(len(header)) {
			copy(p, header[off:])
		}
	}}
}

func zipHeader() []byte {
	name := "db/customers_full.sql"
	h := []byte{'P', 'K', 3, 4, 20, 0, 0, 0, 8, 0}
	h = binary.LittleEndian.AppendUint32(h, 0x5b8e4a10)
	h = binary.LittleEndian.AppendUint32(h, 0x9c1f33d7)
	h = binary.LittleEndian.AppendUint32(h, 3_900_000_000)
	h = binary.LittleEndian.AppendUint32(h, 4_200_000_000)
	h = binary.LittleEndian.AppendUint16(h, uint16(len(name)))
	h = binary.LittleEndian.AppendUint16(h, 0)
	return append(h, name...)
}

func fillSQL(p []byte, off int64) {
	fillRows(p, off, func(id int64) string {
		return fmt.Sprintf("INSERT INTO customers VALUES (%d,'%s','user%d@example.com','$2y$10$%016x%016x');", id+1, Name(id), id+1, mix(id), mix(id+7))
	})
}

func fillLog(p []byte, off int64) {
	start := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	fillRows(p, off, func(id int64) string {
		return fmt.Sprintf("[%s] production.ERROR: Backup job %08x failed, retrying from /backup/latest.zip {\"user\":\"user%d@example.com\"}",
			start.Add(time.Duration(id)*time.Second).Format(time.DateTime), uint32(mix(id)), id+1)
	})
}

const rowSize = 160

// fillRows writes lines of equal length, so any offset can be computed.
func fillRows(p []byte, off int64, line func(id int64) string) {
	for len(p) > 0 {
		row := line(off / rowSize)
		row += strings.Repeat(" ", rowSize-1-len(row)) + "\n"
		n := copy(p, row[off%rowSize:])
		p, off = p[n:], off+int64(n)
	}
}

func mix(n int64) uint64 {
	x := uint64(n+1) * 0x9e3779b97f4a7c15
	x ^= x >> 29
	x *= 0xbf58476d1ce4e5b9
	return x ^ x>>32
}

func Name(id int64) string {
	first := []string{"Anna", "Marek", "Olena", "James", "Sofia", "Lukas", "Ivan", "Nora"}
	last := []string{"Novak", "Kowalski", "Shevchenko", "Miller", "Rossi", "Weber", "Berg", "Silva"}
	x := mix(id)
	return first[x%8] + " " + last[(x>>8)%8]
}
