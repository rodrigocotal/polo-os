// Package ownerapi is the transport between polo, the owner's tool, and
// polod: HTTP with JSON bodies over a Unix socket.
//
// The socket is the approval channel. It is a path in a root-only directory
// on the host, it accepts only peers that run as the same user as polod, and
// it is never served on a network port. A world has its own mount namespace
// and cannot name the path, let alone connect to it.
package ownerapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// DefaultSocket is where polod listens unless POLO_SOCKET says otherwise.
const DefaultSocket = "/run/polod/owner.sock"

// Listen creates the owner socket at path.
func Listen(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	// A socket file left behind by a previous run is removed; anything else
	// at that path is not ours to delete.
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	old := syscall.Umask(0o177)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return &credListener{UnixListener: l, uid: uint32(os.Geteuid())}, nil
}

// credListener drops every connection whose peer is not the user polod runs
// as. The kernel reports the peer's id as seen from polod's user namespace,
// so root inside a world shows up as the unprivileged host id it really is.
type credListener struct {
	*net.UnixListener
	uid uint32
}

func (l *credListener) Accept() (net.Conn, error) {
	for {
		c, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err != nil || uid != l.uid {
			c.Close()
			continue
		}
		return c, nil
	}
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

// Error is a failure reported by polod.
type Error struct {
	Status  int    `json:"-"`
	Message string `json:"error"`
	// Detail carries structured data for some errors, such as the list of
	// conflicting paths of a refused merge.
	Detail json.RawMessage `json:"detail,omitempty"`
}

func (e *Error) Error() string { return e.Message }

// Client talks to polod over the owner socket.
type Client struct {
	Socket string
	hc     *http.Client
}

// NewClient returns a client for the socket at path.
func NewClient(socket string) *Client {
	c := &Client{Socket: socket}
	c.hc = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			DisableKeepAlives: true,
		},
	}
	return c
}

// Raw sends a request and returns the response as it is. The caller closes
// the body. A non-2xx response is turned into an *Error.
func (c *Client) Raw(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://polod"+path, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach polod at %s: %w", c.Socket, unwrapDial(err))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		apiErr := &Error{Status: resp.StatusCode}
		if json.Unmarshal(data, apiErr) != nil || apiErr.Message == "" {
			apiErr.Message = fmt.Sprintf("polod answered %s: %s", resp.Status, bytes.TrimSpace(data))
		}
		return nil, apiErr
	}
	return resp, nil
}

func unwrapDial(err error) error {
	var op *net.OpError
	if errors.As(err, &op) {
		return op.Err
	}
	return err
}

// Call sends in as JSON (if not nil) and decodes the answer into out (if not nil).
func (c *Client) Call(method, path string, in, out any) error {
	return c.CallContext(context.Background(), method, path, in, out)
}

// CallContext is Call with a context.
func (c *Client) CallContext(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	resp, err := c.Raw(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// WaitReady polls until polod answers or the timeout passes.
func (c *Client) WaitReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := c.Call("GET", "/v1/status", nil, nil)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}
