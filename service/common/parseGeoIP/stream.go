package parseGeoIP

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"google.golang.org/protobuf/encoding/protowire"
)

const (
	geoIPStreamBufSize = 64 * 1024
	maxGeoIPFieldBytes = 128 << 20
	maxGroupSkipDepth  = 64
)

// protoStreamReader reads protobuf wire fields incrementally from a buffered
// stream without materializing whole asset files in memory. When rem >= 0,
// reads are bounded to the current length-delimited sub-message.
type protoStreamReader struct {
	br  *bufio.Reader
	rem int64
}

func newProtoStreamReader(r io.Reader) *protoStreamReader {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, geoIPStreamBufSize)
	}
	return &protoStreamReader{br: br, rem: -1}
}

func (r *protoStreamReader) subReader(length int64) *protoStreamReader {
	if r.rem >= 0 {
		r.rem -= length
	}
	return &protoStreamReader{br: r.br, rem: length}
}

func (r *protoStreamReader) ReadByte() (byte, error) {
	if r.rem == 0 {
		return 0, io.EOF
	}
	b, err := r.br.ReadByte()
	if err != nil {
		return 0, err
	}
	if r.rem > 0 {
		r.rem--
	}
	return b, nil
}

func (r *protoStreamReader) readTag() (protowire.Number, protowire.Type, bool, error) {
	if r.rem == 0 {
		return 0, 0, false, nil
	}
	v, err := binary.ReadUvarint(r)
	if err == io.EOF {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	if v > math.MaxUint32 {
		return 0, 0, false, fmt.Errorf("invalid protobuf tag %d", v)
	}
	num, typ := protowire.DecodeTag(v)
	if num < protowire.MinValidNumber || num > protowire.MaxValidNumber {
		return 0, 0, false, fmt.Errorf("invalid protobuf field number %d", num)
	}
	return num, typ, true, nil
}

func (r *protoStreamReader) readVarint() (uint64, error) {
	v, err := binary.ReadUvarint(r)
	if err == io.EOF {
		return 0, io.ErrUnexpectedEOF
	}
	return v, err
}

func (r *protoStreamReader) readLength() (int64, error) {
	n, err := r.readVarint()
	if err != nil {
		return 0, err
	}
	if n > maxGeoIPFieldBytes {
		return 0, fmt.Errorf("protobuf field length %d exceeds limit", n)
	}
	length := int64(n)
	if r.rem >= 0 && length > r.rem {
		return 0, io.ErrUnexpectedEOF
	}
	return length, nil
}

func (r *protoStreamReader) readBytesInto(dst []byte, n int64) ([]byte, error) {
	if n < 0 || (r.rem >= 0 && n > r.rem) {
		return nil, io.ErrUnexpectedEOF
	}
	if int64(cap(dst)) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	if n == 0 {
		return dst[:0], nil
	}
	if _, err := io.ReadFull(r.br, dst); err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if r.rem > 0 {
		r.rem -= n
	}
	return dst, nil
}

func (r *protoStreamReader) discard(n int64) error {
	if n < 0 || (r.rem >= 0 && n > r.rem) {
		return io.ErrUnexpectedEOF
	}
	if n == 0 {
		return nil
	}
	copied, err := io.CopyN(io.Discard, r.br, n)
	if r.rem > 0 {
		r.rem -= copied
	}
	if err != nil {
		if err == io.EOF {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	if copied < n {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func (r *protoStreamReader) skipRemaining() error {
	if r.rem <= 0 {
		return nil
	}
	return r.discard(r.rem)
}

func (r *protoStreamReader) skipValue(num protowire.Number, typ protowire.Type) error {
	return r.skipValueDepth(num, typ, 0)
}

func (r *protoStreamReader) skipValueDepth(num protowire.Number, typ protowire.Type, depth int) error {
	switch typ {
	case protowire.VarintType:
		_, err := r.readVarint()
		return err
	case protowire.Fixed32Type:
		return r.discard(4)
	case protowire.Fixed64Type:
		return r.discard(8)
	case protowire.BytesType:
		n, err := r.readLength()
		if err != nil {
			return err
		}
		return r.discard(n)
	case protowire.StartGroupType:
		if depth >= maxGroupSkipDepth {
			return fmt.Errorf("protobuf group nesting depth exceeded")
		}
		for {
			gNum, gTyp, ok, err := r.readTag()
			if err != nil {
				return err
			}
			if !ok {
				return io.ErrUnexpectedEOF
			}
			if gTyp == protowire.EndGroupType {
				if gNum != num {
					return fmt.Errorf("mismatched protobuf end group %d (want %d)", gNum, num)
				}
				return nil
			}
			if err := r.skipValueDepth(gNum, gTyp, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected protobuf wire type %d", typ)
	}
}
