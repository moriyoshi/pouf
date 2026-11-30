// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// QMP serializes requests, correlates replies, and records events encountered
// between replies. Calls have deadlines; a dead monitor cannot hang cleanup.
//
// A reply that misses its deadline is host-side monitor latency. The monitor
// recovers once: the abandoned reply is discarded when it arrives. A second
// deadline miss while that reply is still outstanding, or any other stream
// error, permanently fails later calls.
type QMP struct {
	conn    net.Conn
	decoder *json.Decoder
	encoder *json.Encoder
	trace   *json.Encoder
	mu      sync.Mutex
	id      uint64
	late    uint64
	broken  error
}

// errQMPTimeout marks a reply that did not arrive before the call deadline.
var errQMPTimeout = errors.New("QMP reply deadline exceeded")

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

type message struct {
	QMP    json.RawMessage `json:"QMP"`
	Return json.RawMessage `json:"return"`
	Error  *struct {
		Class string `json:"class"`
		Desc  string `json:"desc"`
	} `json:"error"`
	Event string `json:"event"`
	ID    uint64 `json:"id"`
}

func OpenQMP(ctx context.Context, path string, trace io.Writer) (*QMP, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	q := &QMP{conn: conn, decoder: json.NewDecoder(conn), encoder: json.NewEncoder(conn), trace: json.NewEncoder(trace)}
	q.deadline(ctx)
	var greeting message
	if err := q.decoder.Decode(&greeting); err != nil {
		conn.Close()
		return nil, err
	}
	if len(greeting.QMP) == 0 {
		conn.Close()
		return nil, fmt.Errorf("missing QMP greeting")
	}
	if _, err := q.Execute(ctx, "qmp_capabilities"); err != nil {
		conn.Close()
		return nil, err
	}
	return q, nil
}

func (q *QMP) deadline(ctx context.Context) {
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = q.conn.SetDeadline(deadline)
}

func (q *QMP) Execute(ctx context.Context, command string) (json.RawMessage, error) {
	return q.ExecuteArgs(ctx, command, nil)
}

func (q *QMP) ExecuteArgs(ctx context.Context, command string, args map[string]any) (json.RawMessage, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	q.deadline(ctx)
	q.id++
	id := q.id
	request := map[string]any{"execute": command, "id": id}
	if args != nil {
		request["arguments"] = args
	}
	if err := q.encoder.Encode(request); err != nil {
		// A partially written request cannot be resynchronized.
		if q.broken == nil {
			q.broken = err
		}
		return nil, err
	}
	if q.broken != nil {
		// The request is still delivered (for example a final quit), but
		// the reply stream is no longer trustworthy.
		return nil, q.broken
	}
	for {
		var raw json.RawMessage
		if err := q.decoder.Decode(&raw); err != nil {
			if !isTimeout(err) {
				q.broken = err
				return nil, err
			}
			err = fmt.Errorf("%w: %w", errQMPTimeout, err)
			if q.late != 0 {
				q.broken = err
				return nil, err
			}
			// json.Decoder errors are sticky. Keep any unparsed part of the
			// late reply and continue reading the same connection.
			q.decoder = json.NewDecoder(io.MultiReader(q.decoder.Buffered(), q.conn))
			q.late = id
			return nil, err
		}
		if err := q.trace.Encode(raw); err != nil {
			return nil, fmt.Errorf("write QMP trace: %w", err)
		}
		var response message
		if err := json.Unmarshal(raw, &response); err != nil {
			return nil, err
		}
		if response.Event != "" {
			continue
		}
		if q.late != 0 && response.ID == q.late {
			q.late = 0
			continue
		}
		if response.ID != id {
			return nil, fmt.Errorf("unexpected QMP response id %d; expected %d", response.ID, id)
		}
		if response.Error != nil {
			return nil, fmt.Errorf("QMP %s: %s: %s", command, response.Error.Class, response.Error.Desc)
		}
		if response.Return == nil {
			return nil, fmt.Errorf("QMP response has no return value")
		}
		return response.Return, nil
	}
}

func (q *QMP) Close() error { return q.conn.Close() }
