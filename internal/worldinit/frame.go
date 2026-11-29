package worldinit

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// In microVM mode polod and the init talk over a stream (see package
// vsock), one connection per request. Descriptors cannot cross a VM
// boundary, so a command's standard streams travel on its connection too.
// Everything is a frame: one byte of type, four bytes of length, payload.
//
//	host -> guest   'q' the Request (first frame of every connection):
//	                    "config", "exec" or "signal"
//	                'd' data for the command's standard input
//	                'e' end of standard input
//	guest -> host   'p' a Reply: "ready", "fatal", "started", "error", "done"
//	                'o' data from the command's standard output
//	                'r' data from its standard error
//	                'x' the Reply "exit": the command has ended
//
// A signal for a running command is a request on a connection of its own,
// naming the command by the id of its "exec". If the host closes a
// command's connection the init kills the command.
const (
	FrameRequest  = 'q'
	FrameStdin    = 'd'
	FrameStdinEOF = 'e'
	FrameReply    = 'p'
	FrameStdout   = 'o'
	FrameStderr   = 'r'
	FrameExit     = 'x'
)

// VMPort is the vsock port the init listens on.
const VMPort = 1

// MaxFrame bounds a frame's payload. Both sides refuse anything longer.
const MaxFrame = 256 << 10

// dataChunk is how much of a stream goes into one frame.
const dataChunk = 32 << 10

// WriteFrame writes one frame.
func WriteFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > MaxFrame {
		return fmt.Errorf("frame of %d bytes is too long", len(payload))
	}
	buf := make([]byte, 5+len(payload))
	buf[0] = typ
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

// WriteJSONFrame writes v as the payload of one frame.
func WriteJSONFrame(w io.Writer, typ byte, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, typ, data)
}

// ReadFrame reads one frame.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:5])
	if n > MaxFrame {
		return 0, nil, fmt.Errorf("frame of %d bytes is too long", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return head[0], payload, nil
}
