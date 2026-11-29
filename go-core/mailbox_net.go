package main

import (
	"bytes"

	"encoding/json"
	"fmt"

	"github.com/libp2p/go-libp2p/core/network"

	"io"
)

func readJSONBounded(r io.Reader, limit int, v any) error {
	raw, e := io.ReadAll(io.LimitReader(r, int64(limit+1)))
	if e != nil {
		return e
	}
	if len(raw) > limit {
		return fmt.Errorf("frame too large")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("trailing frame")
	}
	return nil
}
func writeJSONFrame(s network.Stream, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	n, e := s.Write(b)
	if e != nil {
		return e
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return s.CloseWrite()
}
