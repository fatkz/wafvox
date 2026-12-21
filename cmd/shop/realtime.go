package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	socketGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	socketMaxFrame = 64 << 10
	socketLifetime = 5 * time.Minute

	frameContinuation = 0
	frameText         = 1
	frameBinary       = 2
	frameClose        = 8
	framePing         = 9
	framePong         = 10

	eventsMaxCount = 50
	eventsMaxGap   = 5000
)

var errFrame = errors.New("frame is not acceptable")

func socketAccept(key string) string {
	sum := sha1.Sum([]byte(key + socketGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func readFrame(reader *bufio.Reader) (byte, []byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(reader, head); err != nil {
		return 0, nil, err
	}
	if head[0]&0x70 != 0 || head[1]&0x80 == 0 {
		return 0, nil, errFrame
	}
	size := uint64(head[1] & 0x7f)
	switch size {
	case 126:
		extended := make([]byte, 2)
		if _, err := io.ReadFull(reader, extended); err != nil {
			return 0, nil, err
		}
		size = uint64(binary.BigEndian.Uint16(extended))
	case 127:
		extended := make([]byte, 8)
		if _, err := io.ReadFull(reader, extended); err != nil {
			return 0, nil, err
		}
		size = binary.BigEndian.Uint64(extended)
	}
	if size > socketMaxFrame {
		return 0, nil, errFrame
	}
	mask := make([]byte, 4)
	if _, err := io.ReadFull(reader, mask); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return 0, nil, err
	}
	for index := range payload {
		payload[index] ^= mask[index%4]
	}
	return head[0], payload, nil
}

func writeFrame(writer *bufio.Writer, first byte, payload []byte) error {
	head := []byte{first}
	switch {
	case len(payload) < 126:
		head = append(head, byte(len(payload)))
	case len(payload) <= 0xffff:
		head = binary.BigEndian.AppendUint16(append(head, 126), uint16(len(payload)))
	default:
		head = binary.BigEndian.AppendUint64(append(head, 127), uint64(len(payload)))
	}
	if _, err := writer.Write(head); err != nil {
		return err
	}
	if _, err := writer.Write(payload); err != nil {
		return err
	}
	return writer.Flush()
}

func socketEcho(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" || r.Header.Get("Sec-WebSocket-Version") != "13" {
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Connection", "Upgrade")
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "upgrade_required"})
		return
	}
	conn, stream, err := http.NewResponseController(w).Hijack()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "upgrade_unavailable"})
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(socketLifetime))
	fmt.Fprintf(stream, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", socketAccept(key))
	if stream.Flush() != nil {
		return
	}
	for {
		first, payload, err := readFrame(stream.Reader)
		if err != nil {
			if errors.Is(err, errFrame) {
				writeFrame(stream.Writer, 0x80|frameClose, []byte{0x03, 0xea})
			}
			return
		}
		switch first & 0x0f {
		case frameClose:
			writeFrame(stream.Writer, 0x80|frameClose, payload[:min(len(payload), 2)])
			return
		case framePing:
			err = writeFrame(stream.Writer, 0x80|framePong, payload)
		case frameText, frameBinary, frameContinuation:
			err = writeFrame(stream.Writer, first, payload)
		}
		if err != nil {
			return
		}
	}
}

func bounded(raw string, fallback, least, most int) int {
	value, err := strconv.Atoi(raw)
	if err != nil || value < least || value > most {
		return fallback
	}
	return value
}

func eventFeed(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	count := bounded(values.Get("count"), 3, 1, eventsMaxCount)
	gap := time.Duration(bounded(values.Get("gap"), 100, 0, eventsMaxGap)) * time.Millisecond
	control := http.NewResponseController(w)
	control.SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	for number := 1; number <= count; number++ {
		control.SetWriteDeadline(time.Now().Add(gap + 30*time.Second))
		fmt.Fprintf(w, "id: %d\nevent: tick\ndata: {\"n\":%d,\"of\":%d}\n\n", number, number, count)
		if control.Flush() != nil {
			return
		}
		if number == count {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(gap):
		}
	}
}

func realtime(routes *http.ServeMux) {
	routes.HandleFunc("GET /ws/echo", socketEcho)
	routes.HandleFunc("GET /events", eventFeed)
}
