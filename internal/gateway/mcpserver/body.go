// SPDX-License-Identifier: AGPL-3.0-only

package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

var (
	errBadJSON  = errors.New("the request is not valid JSON")
	errRepeated = errors.New("the request repeats a key")
)

// checkBody refuses a request that two programs could read differently. JSON
// allows the same key twice, and most readers keep the last. A prompt that
// shows the first would then not match what runs. Keys that differ only in case
// count as the same.
func checkBody(data []byte) error {
	if !utf8.Valid(data) {
		return errBadJSON
	}
	type level struct {
		keys map[string]bool // nil for a list
		key  bool            // the next token is a key
	}
	var stack []level
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for values := 0; ; {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) && len(stack) == 0 && values == 1 {
			return nil
		}
		if err != nil {
			return errBadJSON
		}
		if n := len(stack); n > 0 && stack[n-1].key {
			if name, ok := token.(string); ok {
				name = strings.ToLower(name)
				if stack[n-1].keys[name] {
					return errRepeated
				}
				stack[n-1].keys[name] = true
				stack[n-1].key = false
				continue
			}
		}
		switch token {
		case json.Delim('{'):
			stack = append(stack, level{keys: map[string]bool{}, key: true})
			continue
		case json.Delim('['):
			stack = append(stack, level{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		// A whole value has ended.
		if n := len(stack); n == 0 {
			values++
		} else if stack[n-1].keys != nil {
			stack[n-1].key = true
		}
	}
}
