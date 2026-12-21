package olap

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	deadDir  = "dead"
	deadName = "refused.jsonl"
)

var errDeadFull = errors.New("dead-letter store is full")

type deadEntry struct {
	At      string          `json:"at"`
	Table   string          `json:"table"`
	ID      string          `json:"id"`
	Status  int             `json:"status"`
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Row     json.RawMessage `json:"row"`
}

type deadLetters struct {
	path     string
	maxBytes int64
	sync     func(*os.File) error
	mu       sync.Mutex
}

func openDead(dir string, maxBytes int64, sync func(*os.File) error) (*deadLetters, error) {
	full := filepath.Join(dir, deadDir)
	if err := os.MkdirAll(full, 0o700); err != nil {
		return nil, errors.New("dead-letter directory could not be created")
	}
	return &deadLetters{path: filepath.Join(full, deadName), maxBytes: maxBytes, sync: sync}, nil
}

func (d *deadLetters) size() int64 {
	info, err := os.Stat(d.path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func (d *deadLetters) put(item record, refusal *Refusal, at time.Time) error {
	data, err := json.Marshal(deadEntry{At: at.UTC().Format(time.RFC3339), Table: item.table, ID: item.id, Status: refusal.Status, Code: refusal.Code, Message: refusal.Message, Row: item.row})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.size()+int64(len(data)) > d.maxBytes {
		return errDeadFull
	}
	file, err := os.OpenFile(d.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return errors.New("dead-letter file could not be opened")
	}
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return errors.New("dead-letter file could not be written")
	}
	if err := d.sync(file); err != nil {
		return errors.New("dead-letter file could not be stored")
	}
	return nil
}
