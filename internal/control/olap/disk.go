package olap

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	segmentSuffix = ".seg"
	cursorName    = "cursor.json"
	frameOverhead = 10
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

type position struct {
	Segment int64 `json:"segment"`
	Offset  int64 `json:"offset"`
}

type record struct {
	table string
	id    string
	row   []byte
}

type disk struct {
	dir          string
	segmentBytes int64
	maxBytes     int64
	sync         func(*os.File) error

	mu      sync.Mutex
	order   []int64
	sizes   map[int64]int64
	total   int64
	head    *os.File
	cursor  position
	corrupt int64
}

func frame(payload []byte) []byte {
	out := make([]byte, 0, len(payload)+frameOverhead)
	var sum [4]byte
	value := crc32.Checksum(payload, castagnoli)
	sum[0], sum[1], sum[2], sum[3] = byte(value>>24), byte(value>>16), byte(value>>8), byte(value)
	out = hex.AppendEncode(out, sum[:])
	out = append(out, ' ')
	out = append(out, payload...)
	return append(out, '\n')
}

func unframe(line []byte) ([]byte, bool) {
	if len(line) < frameOverhead || line[8] != ' ' || line[len(line)-1] != '\n' {
		return nil, false
	}
	var sum [4]byte
	if _, err := hex.Decode(sum[:], line[:8]); err != nil {
		return nil, false
	}
	payload := line[9 : len(line)-1]
	value := uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	if crc32.Checksum(payload, castagnoli) != value {
		return nil, false
	}
	return payload, true
}

func segmentName(id int64) string {
	return fmt.Sprintf("%020d%s", id, segmentSuffix)
}

func syncFile(file *os.File) error {
	return file.Sync()
}

func openDisk(dir string, segmentBytes, maxBytes int64, sync func(*os.File) error) (*disk, error) {
	if sync == nil {
		sync = syncFile
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errors.New("analytics queue directory could not be created")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("analytics queue directory could not be read")
	}
	d := &disk{dir: dir, segmentBytes: segmentBytes, maxBytes: maxBytes, sync: sync, sizes: map[int64]int64{}}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, segmentSuffix) {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimSuffix(name, segmentSuffix), 10, 64)
		if err != nil || id < 1 {
			continue
		}
		d.order = append(d.order, id)
	}
	sort.Slice(d.order, func(i, j int) bool { return d.order[i] < d.order[j] })
	if data, err := os.ReadFile(filepath.Join(dir, cursorName)); err == nil {
		if json.Unmarshal(data, &d.cursor) != nil || d.cursor.Segment < 0 || d.cursor.Offset < 0 {
			return nil, errors.New("analytics queue cursor is damaged, manual inspection required")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("analytics queue cursor could not be read")
	}
	kept := d.order[:0]
	for _, id := range d.order {
		if id < d.cursor.Segment {
			os.Remove(filepath.Join(dir, segmentName(id)))
			continue
		}
		kept = append(kept, id)
	}
	d.order = kept
	for index, id := range d.order {
		path := filepath.Join(dir, segmentName(id))
		info, err := os.Stat(path)
		if err != nil {
			return nil, errors.New("analytics queue segment could not be read")
		}
		size := info.Size()
		if index == len(d.order)-1 {
			valid, err := validLength(path)
			if err != nil {
				return nil, errors.New("analytics queue segment could not be read")
			}
			if valid < size {
				if err := os.Truncate(path, valid); err != nil {
					return nil, errors.New("analytics queue segment could not be repaired")
				}
				size = valid
			}
		}
		d.sizes[id] = size
		d.total += size
	}
	if len(d.order) == 0 || d.cursor.Segment < d.order[0] {
		first := int64(1)
		if len(d.order) > 0 {
			first = d.order[0]
		} else if d.cursor.Segment > 0 {
			first = d.cursor.Segment
		}
		d.cursor = position{Segment: first}
	}
	if size, found := d.sizes[d.cursor.Segment]; found && d.cursor.Offset > size {
		d.cursor.Offset = size
	}
	if len(d.order) == 0 {
		if err := d.rotate(d.cursor.Segment); err != nil {
			return nil, err
		}
		return d, nil
	}
	last := d.order[len(d.order)-1]
	file, err := os.OpenFile(filepath.Join(dir, segmentName(last)), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, errors.New("analytics queue segment could not be opened")
	}
	d.head = file
	return d, nil
}

func validLength(path string) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 1<<16)
	var valid int64
	for {
		line, err := reader.ReadBytes('\n')
		if err == io.EOF {
			return valid, nil
		}
		if err != nil {
			return 0, err
		}
		valid += int64(len(line))
	}
}

func (d *disk) rotate(id int64) error {
	if d.head != nil {
		d.head.Close()
		d.head = nil
	}
	file, err := os.OpenFile(filepath.Join(d.dir, segmentName(id)), os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("analytics queue segment could not be created")
	}
	d.head = file
	d.order = append(d.order, id)
	d.sizes[id] = 0
	return nil
}

func (d *disk) append(frames [][]byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.head == nil {
		return 0, errors.New("analytics queue is closed")
	}
	written := 0
	var chunk bytes.Buffer
	flush := func() error {
		if chunk.Len() == 0 {
			return nil
		}
		last := d.order[len(d.order)-1]
		size := int64(chunk.Len())
		if _, err := d.head.Write(chunk.Bytes()); err != nil {
			os.Truncate(filepath.Join(d.dir, segmentName(last)), d.sizes[last])
			return err
		}
		if err := d.sync(d.head); err != nil {
			os.Truncate(filepath.Join(d.dir, segmentName(last)), d.sizes[last])
			return err
		}
		d.sizes[last] += size
		d.total += size
		chunk.Reset()
		return nil
	}
	pending := 0
	for _, item := range frames {
		last := d.order[len(d.order)-1]
		if d.total+int64(chunk.Len())+int64(len(item)) > d.maxBytes {
			break
		}
		if d.sizes[last]+int64(chunk.Len()) >= d.segmentBytes {
			if err := flush(); err != nil {
				return written, err
			}
			written += pending
			pending = 0
			if err := d.rotate(last + 1); err != nil {
				return written, err
			}
		}
		chunk.Write(item)
		pending++
	}
	if err := flush(); err != nil {
		return written, err
	}
	return written + pending, nil
}

func (d *disk) read(maxRecords int, maxBytes int64) ([]record, position, error) {
	d.mu.Lock()
	cursor := d.cursor
	order := append([]int64(nil), d.order...)
	sizes := make(map[int64]int64, len(order))
	for _, id := range order {
		sizes[id] = d.sizes[id]
	}
	d.mu.Unlock()
	out := []record{}
	var taken, damaged int64
	for _, id := range order {
		if id < cursor.Segment {
			continue
		}
		offset := int64(0)
		if id == cursor.Segment {
			offset = cursor.Offset
		}
		size := sizes[id]
		if offset >= size {
			if id != order[len(order)-1] {
				cursor = position{Segment: id + 1}
			}
			continue
		}
		file, err := os.Open(filepath.Join(d.dir, segmentName(id)))
		if err != nil {
			return nil, cursor, errors.New("analytics queue segment could not be opened")
		}
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			file.Close()
			return nil, cursor, errors.New("analytics queue segment could not be read")
		}
		reader := bufio.NewReaderSize(io.LimitReader(file, size-offset), 1<<16)
		full := false
		for {
			if len(out) >= maxRecords || taken >= maxBytes {
				full = true
				break
			}
			line, err := reader.ReadBytes('\n')
			if err != nil {
				offset += int64(len(line))
				break
			}
			offset += int64(len(line))
			payload, ok := unframe(line)
			var item envelope
			if !ok || json.Unmarshal(payload, &item) != nil || !tables[item.Table] || len(item.Row) == 0 {
				damaged++
				continue
			}
			out = append(out, record{table: item.Table, id: item.ID, row: item.Row})
			taken += int64(len(line))
		}
		file.Close()
		cursor = position{Segment: id, Offset: offset}
		if full {
			break
		}
		if id != order[len(order)-1] {
			cursor = position{Segment: id + 1}
		}
	}
	if damaged > 0 {
		d.mu.Lock()
		d.corrupt += damaged
		d.mu.Unlock()
	}
	return out, cursor, nil
}

func (d *disk) ack(next position) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if next.Segment < d.cursor.Segment || next.Segment == d.cursor.Segment && next.Offset < d.cursor.Offset {
		return nil
	}
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(d.dir, cursorName), data, d.sync); err != nil {
		return errors.New("analytics queue cursor could not be stored")
	}
	d.cursor = next
	last := d.order[len(d.order)-1]
	kept := d.order[:0]
	for _, id := range d.order {
		if id < next.Segment && id != last {
			os.Remove(filepath.Join(d.dir, segmentName(id)))
			d.total -= d.sizes[id]
			delete(d.sizes, id)
			continue
		}
		kept = append(kept, id)
	}
	d.order = kept
	return nil
}

func writeAtomic(path string, data []byte, sync func(*os.File) error) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := sync(temp); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (d *disk) pending() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	var bytes int64
	for _, id := range d.order {
		switch {
		case id < d.cursor.Segment:
		case id == d.cursor.Segment:
			bytes += d.sizes[id] - d.cursor.Offset
		default:
			bytes += d.sizes[id]
		}
	}
	if bytes < 0 {
		return 0
	}
	return bytes
}

func (d *disk) used() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.total
}

func (d *disk) damaged() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.corrupt
}

func (d *disk) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.head != nil {
		d.head.Close()
		d.head = nil
	}
}
