package ids

import (
	"crypto/rand"
	"time"
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func New(prefix string) string {
	return NewAt(prefix, time.Now())
}

func NewAt(prefix string, now time.Time) string {
	var raw [16]byte
	ms := uint64(now.UnixMilli())
	raw[0] = byte(ms >> 40)
	raw[1] = byte(ms >> 32)
	raw[2] = byte(ms >> 24)
	raw[3] = byte(ms >> 16)
	raw[4] = byte(ms >> 8)
	raw[5] = byte(ms)
	rand.Read(raw[6:])
	out := make([]byte, len(prefix)+26)
	copy(out, prefix)
	dst := out[len(prefix):]
	dst[0] = alphabet[(raw[0]&224)>>5]
	dst[1] = alphabet[raw[0]&31]
	dst[2] = alphabet[(raw[1]&248)>>3]
	dst[3] = alphabet[((raw[1]&7)<<2)|((raw[2]&192)>>6)]
	dst[4] = alphabet[(raw[2]&62)>>1]
	dst[5] = alphabet[((raw[2]&1)<<4)|((raw[3]&240)>>4)]
	dst[6] = alphabet[((raw[3]&15)<<1)|((raw[4]&128)>>7)]
	dst[7] = alphabet[(raw[4]&124)>>2]
	dst[8] = alphabet[((raw[4]&3)<<3)|((raw[5]&224)>>5)]
	dst[9] = alphabet[raw[5]&31]
	dst[10] = alphabet[(raw[6]&248)>>3]
	dst[11] = alphabet[((raw[6]&7)<<2)|((raw[7]&192)>>6)]
	dst[12] = alphabet[(raw[7]&62)>>1]
	dst[13] = alphabet[((raw[7]&1)<<4)|((raw[8]&240)>>4)]
	dst[14] = alphabet[((raw[8]&15)<<1)|((raw[9]&128)>>7)]
	dst[15] = alphabet[(raw[9]&124)>>2]
	dst[16] = alphabet[((raw[9]&3)<<3)|((raw[10]&224)>>5)]
	dst[17] = alphabet[raw[10]&31]
	dst[18] = alphabet[(raw[11]&248)>>3]
	dst[19] = alphabet[((raw[11]&7)<<2)|((raw[12]&192)>>6)]
	dst[20] = alphabet[(raw[12]&62)>>1]
	dst[21] = alphabet[((raw[12]&1)<<4)|((raw[13]&240)>>4)]
	dst[22] = alphabet[((raw[13]&15)<<1)|((raw[14]&128)>>7)]
	dst[23] = alphabet[(raw[14]&124)>>2]
	dst[24] = alphabet[((raw[14]&3)<<3)|((raw[15]&224)>>5)]
	dst[25] = alphabet[raw[15]&31]
	return string(out)
}
