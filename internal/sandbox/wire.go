package sandbox

import (
	"encoding/binary"
	"errors"

	"wafcore/internal/imagecheck"
)

const (
	requestHeadSize = 57
	answerHeadSize  = 54
	textCeiling     = 256
	codeCeiling     = 64
	answerResult    = 0
	answerProblem   = 1
	typeBitJPEG     = 1
	typeBitPNG      = 2
)

var (
	requestMagic = []byte("WVQ1")
	answerMagic  = []byte("WVA1")
	errWire      = errors.New("sandbox: malformed frame")
)

type requestHead struct {
	memory      uint64
	cpu         uint64
	limits      imagecheck.Limits
	nameLen     int
	declaredLen int
	dataLen     uint64
}

type answer struct {
	problem string
	kind    string
	width   int
	height  int
	digest  [32]byte
	data    []byte
}

func encodeRequestHead(head requestHead) []byte {
	out := make([]byte, 0, requestHeadSize+2*textCeiling)
	out = append(out, requestMagic...)
	out = binary.BigEndian.AppendUint64(out, head.memory)
	out = binary.BigEndian.AppendUint64(out, head.cpu)
	out = binary.BigEndian.AppendUint64(out, uint64(head.limits.MaxBytes))
	out = binary.BigEndian.AppendUint64(out, uint64(head.limits.MaxPixels))
	out = binary.BigEndian.AppendUint32(out, uint32(head.limits.MaxWidth))
	out = binary.BigEndian.AppendUint32(out, uint32(head.limits.MaxHeight))
	mask := byte(0)
	for _, kind := range head.limits.Types {
		mask |= typeBit(kind)
	}
	out = append(out, mask)
	out = binary.BigEndian.AppendUint16(out, uint16(head.nameLen))
	out = binary.BigEndian.AppendUint16(out, uint16(head.declaredLen))
	return binary.BigEndian.AppendUint64(out, head.dataLen)
}

func decodeRequestHead(b []byte) (requestHead, error) {
	if len(b) != requestHeadSize || string(b[:4]) != string(requestMagic) {
		return requestHead{}, errWire
	}
	head := requestHead{memory: binary.BigEndian.Uint64(b[4:]), cpu: binary.BigEndian.Uint64(b[12:])}
	maxBytes, maxPixels := binary.BigEndian.Uint64(b[20:]), binary.BigEndian.Uint64(b[28:])
	maxWidth, maxHeight := binary.BigEndian.Uint32(b[36:]), binary.BigEndian.Uint32(b[40:])
	if maxBytes > 1<<62 || maxPixels > 1<<62 || maxWidth > 1<<30 || maxHeight > 1<<30 {
		return requestHead{}, errWire
	}
	head.limits = imagecheck.Limits{MaxBytes: int64(maxBytes), MaxPixels: int64(maxPixels), MaxWidth: int(maxWidth), MaxHeight: int(maxHeight)}
	if b[44]&typeBitJPEG != 0 {
		head.limits.Types = append(head.limits.Types, imagecheck.TypeJPEG)
	}
	if b[44]&typeBitPNG != 0 {
		head.limits.Types = append(head.limits.Types, imagecheck.TypePNG)
	}
	head.nameLen, head.declaredLen = int(binary.BigEndian.Uint16(b[45:])), int(binary.BigEndian.Uint16(b[47:]))
	head.dataLen = binary.BigEndian.Uint64(b[49:])
	if b[44] > typeBitJPEG|typeBitPNG || head.limits.Validate() != nil || head.nameLen > textCeiling || head.declaredLen > textCeiling {
		return requestHead{}, errWire
	}
	if head.memory < memoryFloor || head.memory > memoryCeiling || head.cpu < 1 || head.cpu > cpuCeiling {
		return requestHead{}, errWire
	}
	return head, nil
}

func encodeProblemAnswer(code string) []byte {
	out := append([]byte{}, answerMagic...)
	out = append(out, answerProblem, byte(len(code)))
	return append(out, code...)
}

func encodeResultHead(kind string, width, height int, digest [32]byte, size int) []byte {
	out := make([]byte, 0, answerHeadSize)
	out = append(out, answerMagic...)
	out = append(out, answerResult, typeBit(kind))
	out = binary.BigEndian.AppendUint32(out, uint32(width))
	out = binary.BigEndian.AppendUint32(out, uint32(height))
	out = append(out, digest[:]...)
	return binary.BigEndian.AppendUint64(out, uint64(size))
}

func decodeAnswer(b []byte) (answer, error) {
	if len(b) < 6 || string(b[:4]) != string(answerMagic) {
		return answer{}, errWire
	}
	switch b[4] {
	case answerProblem:
		code := b[6:]
		if len(code) == 0 || len(code) > codeCeiling || len(code) != int(b[5]) {
			return answer{}, errWire
		}
		for _, c := range code {
			if c != '_' && (c < 'A' || c > 'Z') {
				return answer{}, errWire
			}
		}
		return answer{problem: string(code)}, nil
	case answerResult:
		if len(b) < answerHeadSize {
			return answer{}, errWire
		}
		reply := answer{width: int(binary.BigEndian.Uint32(b[6:])), height: int(binary.BigEndian.Uint32(b[10:])), data: b[answerHeadSize:]}
		switch b[5] {
		case typeBitJPEG:
			reply.kind = imagecheck.TypeJPEG
		case typeBitPNG:
			reply.kind = imagecheck.TypePNG
		default:
			return answer{}, errWire
		}
		copy(reply.digest[:], b[14:46])
		if binary.BigEndian.Uint64(b[46:]) != uint64(len(reply.data)) {
			return answer{}, errWire
		}
		return reply, nil
	}
	return answer{}, errWire
}

func typeBit(kind string) byte {
	switch kind {
	case imagecheck.TypeJPEG:
		return typeBitJPEG
	case imagecheck.TypePNG:
		return typeBitPNG
	}
	return 0
}
