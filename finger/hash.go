package finger

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
)

// BodyMD5 计算 body 的 md5 hex（观测构造用）。
func BodyMD5(b []byte) string {
	sum := md5.Sum(b)
	return hex.EncodeToString(sum[:])
}

// IconMD5 计算 favicon 原始字节的 md5 hex。
func IconMD5(b []byte) string { return BodyMD5(b) }

// IconMMH3 计算 fofa 风格的 icon_hash：mmh3_32(base64(favicon)) 的带符号十进制。
func IconMMH3(b []byte) string {
	encoded := base64.StdEncoding.EncodeToString(b)
	h := murmur3_32([]byte(encoded), 0)
	return int32ToString(int32(h))
}

// murmur3_32 是 MurmurHash3 x86_32（与 fofa 的 icon_hash 算法一致）。
func murmur3_32(data []byte, seed uint32) uint32 {
	const (
		c1 = 0xcc9e2d51
		c2 = 0x1b873593
	)
	h := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k uint32
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

func int32ToString(v int32) string {
	if v < 0 {
		return "-" + uint32String(uint32(-v))
	}
	return uint32String(uint32(v))
}

func uint32String(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
