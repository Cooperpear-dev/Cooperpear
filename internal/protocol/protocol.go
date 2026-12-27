// SPDX-License-Identifier: AGPL-3.0-only

// Package protocol defines the messages the gateway and the guard exchange.
//
// One SSH session carries one JSON request on stdin and one JSON reply on
// stdout. Both sides treat the other as hostile.
package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"unicode/utf8"
)

const (
	// Version is the first protocol version. Every guard knows it, and it never
	// changes.
	Version = 1
	// VersionApprovals adds Request.Approved and Action.AlwaysAsk. Guards from
	// v0.1.0 know it.
	VersionApprovals = 2
	// MaxRequestBytes is the largest request the guard will read.
	MaxRequestBytes = 64 << 10
	// MaxReplyBytes is more than any reply the guard sends. The gateway should
	// drop the connection past this.
	MaxReplyBytes = 1 << 20
	// MaxCommandBytes is small enough for the audit log to record every
	// command in full.
	MaxCommandBytes = 8 << 10
	// MaxPathBytes is the longest file path accepted.
	MaxPathBytes = 4096
	// SSHCommand is the only command string the gateway may ask sshd to run.
	// The forced command replaces it.
	SSHCommand = "guard"
)

// Op names one operation.
type Op string

// The operations the guard knows.
const (
	OpInfo       Op = "info"
	OpStatus     Op = "status"
	OpReadLogs   Op = "read_logs"
	OpReadFile   Op = "read_file"
	OpRunAction  Op = "run_action"
	OpRunCommand Op = "run_command"
	OpStartJob   Op = "start_job"
	OpJobStatus  Op = "job_status"
	OpJobOutput  Op = "job_output"
)

// Code says why a request failed.
type Code string

// The error codes a reply can carry.
const (
	CodeBadRequest  Code = "bad_request"
	CodeDenied      Code = "denied"
	CodeLocked      Code = "locked"
	CodeRateLimited Code = "rate_limited"
	CodeNotFound    Code = "not_found"
	CodeBusy        Code = "busy"
	CodeInternal    Code = "internal"
)

// Request is one instruction from the gateway.
type Request struct {
	V  int    `json:"v"`
	ID string `json:"id"`
	// Actor is the signed-in email, as the gateway reports it. The guard
	// records it but cannot check it.
	Actor string `json:"actor"`
	Op    Op     `json:"op"`

	Path    string `json:"path,omitempty"`
	Offset  int64  `json:"offset,omitempty"`
	Limit   int    `json:"limit,omitempty"`
	Lines   int    `json:"lines,omitempty"`
	Source  string `json:"source,omitempty"`
	Action  string `json:"action,omitempty"`
	Command string `json:"command,omitempty"`
	Job     string `json:"job,omitempty"`

	// Approved says that the owner approved this exact request. The guard
	// can't check that. From version 2.
	Approved bool `json:"approved,omitempty"`
}

// Error is a failed request.
type Error struct {
	Code    Code   `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

// Errorf builds an Error.
func Errorf(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Reply is the guard's answer. Exactly one of Error and the result fields is
// set.
type Reply struct {
	V       int     `json:"v"`
	ID      string  `json:"id"`
	Error   *Error  `json:"error,omitempty"`
	Warning string  `json:"warning,omitempty"`
	Info    *Info   `json:"info,omitempty"`
	Status  *Status `json:"status,omitempty"`
	Text    *Text   `json:"text,omitempty"`
	Run     *Run    `json:"run,omitempty"`
	Job     *Job    `json:"job,omitempty"`
}

// Info describes what the policy allows.
type Info struct {
	GuardVersion string   `json:"guard_version"`
	Mode         string   `json:"mode"`
	ReadPaths    []string `json:"read_paths"`
	Logs         []string `json:"logs"`
	Services     []string `json:"services"`
	Actions      []Action `json:"actions"`
}

// Action is one named action.
type Action struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	// JobOnly means the action can take longer than a direct call allows.
	JobOnly bool `json:"job_only"`
	// AlwaysAsk means the guard refuses to run it without an approval. From
	// version 2.
	AlwaysAsk bool `json:"always_ask,omitempty"`
}

// Status is the health of the server.
type Status struct {
	OS             string    `json:"os"`
	Kernel         string    `json:"kernel"`
	UptimeSeconds  int64     `json:"uptime_seconds"`
	Load           string    `json:"load"`
	MemoryTotal    uint64    `json:"memory_total_bytes"`
	MemoryFree     uint64    `json:"memory_available_bytes"`
	Disks          []Disk    `json:"disks"`
	Services       []Service `json:"services"`
	RebootRequired bool      `json:"reboot_required"`
}

// Disk is one mounted filesystem.
type Disk struct {
	Mount string `json:"mount"`
	Total uint64 `json:"total_bytes"`
	Free  uint64 `json:"available_bytes"`
}

// Service is one systemd unit.
type Service struct {
	Unit  string `json:"unit"`
	State string `json:"state"`
}

// Text is a window of a file, a log or a job's output.
type Text struct {
	Content string `json:"content"`
	// NextOffset is where to carry on reading. It is absent at the end.
	NextOffset int64 `json:"next_offset,omitempty"`
	// Truncated means older content was left out.
	Truncated bool `json:"truncated,omitempty"`
	// Redacted counts the values hidden. Redaction is best effort.
	Redacted int `json:"redacted,omitempty"`
}

// Run is a finished action or command.
type Run struct {
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Output     string `json:"output"`
	Truncated  bool   `json:"truncated,omitempty"`
	Redacted   int    `json:"redacted,omitempty"`
}

// Job is the state of a background job.
type Job struct {
	ID string `json:"id"`
	// State is running, finished or lost. Lost means it stopped without
	// recording a result, for example after a reboot or a lock.
	State     string `json:"state"`
	Started   string `json:"started"`
	Ended     string `json:"ended,omitempty"`
	ExitCode  *int   `json:"exit_code,omitempty"`
	TimedOut  bool   `json:"timed_out,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

var (
	idRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	actorRE = regexp.MustCompile(`^[!-~]{1,254}$`)
	nameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	jobRE   = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// ValidName reports whether s can name an action or a log source.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ValidJob reports whether s has the shape of a job ID.
func ValidJob(s string) bool { return jobRE.MatchString(s) }

// StrictUnmarshal decodes exactly one JSON value. It refuses unknown fields,
// repeated fields and field names in the wrong case, which Go would accept.
// Two readers must never see two meanings in one message.
func StrictUnmarshal(data []byte, v any) error {
	if !utf8.Valid(data) {
		return errors.New("not valid UTF-8")
	}
	if err := checkKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("extra data after the JSON value")
	}
	return nil
}

var keyRE = regexp.MustCompile(`^[a-z0-9_]+$`)

// checkKeys makes sure each object names each field once, in lower case.
func checkKeys(data []byte) error {
	type level struct {
		seen map[string]bool // Nil for an array.
		key  bool            // The next token is a field name.
	}
	var stack []level
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
			stack = stack[:len(stack)-1]
			continue
		}
		if n := len(stack); n > 0 && stack[n-1].seen != nil {
			top := &stack[n-1]
			if top.key {
				name, _ := tok.(string)
				if !keyRE.MatchString(name) {
					return fmt.Errorf("field name %q is not valid", name)
				}
				if top.seen[name] {
					return fmt.Errorf("field %q appears twice", name)
				}
				top.seen[name], top.key = true, false
				continue
			}
			top.key = true
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, level{seen: map[string]bool{}, key: true})
		case json.Delim('['):
			stack = append(stack, level{})
		}
	}
}

// ParseRequest decodes and checks a request. Fields that do not belong to the
// operation are refused, so nothing is silently ignored.
func ParseRequest(data []byte) (*Request, *Error) {
	if len(data) > MaxRequestBytes {
		return nil, Errorf(CodeBadRequest, "request is larger than %d bytes", MaxRequestBytes)
	}
	var r Request
	if err := StrictUnmarshal(data, &r); err != nil {
		return nil, Errorf(CodeBadRequest, "request is not valid: %v", err)
	}
	if r.V != Version && r.V != VersionApprovals {
		return nil, Errorf(CodeBadRequest, "protocol version %d is not supported", r.V)
	}
	if !idRE.MatchString(r.ID) {
		return nil, Errorf(CodeBadRequest, "id is missing or not valid")
	}
	if !actorRE.MatchString(r.Actor) {
		return nil, Errorf(CodeBadRequest, "actor is missing or not valid")
	}
	if err := checkFields(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

func checkFields(r *Request) *Error {
	// Blank each field the operation uses. Anything left does not belong.
	rest := *r
	rest.V, rest.ID, rest.Actor, rest.Op = 0, "", "", ""
	if r.V >= VersionApprovals && r.Action != "" && (r.Op == OpRunAction || r.Op == OpStartJob) {
		rest.Approved = false
	}
	bad := func(msg string) *Error { return Errorf(CodeBadRequest, "%s", msg) }

	switch r.Op {
	case OpInfo, OpStatus:
	case OpReadLogs:
		rest.Source, rest.Lines = "", 0
		if !ValidName(r.Source) {
			return bad("source is missing or not valid")
		}
	case OpReadFile:
		rest.Path, rest.Offset, rest.Limit, rest.Lines = "", 0, 0, 0
		if r.Path == "" || len(r.Path) > MaxPathBytes {
			return bad("path is missing or too long")
		}
		if r.Lines != 0 && (r.Offset != 0 || r.Limit != 0) {
			return bad("use lines, or offset and limit, not both")
		}
	case OpRunAction:
		rest.Action = ""
		if !ValidName(r.Action) {
			return bad("action is missing or not valid")
		}
	case OpRunCommand:
		rest.Command = ""
		if err := checkCommand(r.Command); err != nil {
			return err
		}
	case OpStartJob:
		rest.Action, rest.Command = "", ""
		if (r.Action == "") == (r.Command == "") {
			return bad("give either an action or a command")
		}
		if r.Action != "" && !ValidName(r.Action) {
			return bad("action is not valid")
		}
		if r.Command != "" {
			if err := checkCommand(r.Command); err != nil {
				return err
			}
		}
	case OpJobStatus:
		rest.Job = ""
		if !ValidJob(r.Job) {
			return bad("job is missing or not valid")
		}
	case OpJobOutput:
		rest.Job, rest.Offset, rest.Limit = "", 0, 0
		if !ValidJob(r.Job) {
			return bad("job is missing or not valid")
		}
	default:
		return bad("unknown operation")
	}
	if r.Offset < 0 || r.Limit < 0 || r.Lines < 0 {
		return bad("offset, limit and lines cannot be negative")
	}
	if rest != (Request{}) {
		return bad("request has a field that does not belong to this operation")
	}
	return nil
}

func checkCommand(c string) *Error {
	if c == "" || len(c) > MaxCommandBytes {
		return Errorf(CodeBadRequest, "command must be 1 to %d bytes", MaxCommandBytes)
	}
	if bytes.IndexByte([]byte(c), 0) >= 0 {
		return Errorf(CodeBadRequest, "command contains a NUL byte")
	}
	return nil
}
