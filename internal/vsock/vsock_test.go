package vsock

import (
	"bufio"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeHypervisor listens the way a hypervisor does for its guest's vsock
// device: on a Unix socket, where a host program says "CONNECT <port>" and
// is told "OK <port>" once the guest has accepted. answer decides what this
// one says back; an empty answer means it closes without a word.
func fakeHypervisor(t *testing.T, answer string, echo bool) (path string, asked chan string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "vsock.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	asked = make(chan string, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				line, _ := r.ReadString('\n')
				asked <- line
				if answer == "" {
					return
				}
				if answer == "hang" {
					// Says nothing for longer than any test waits.
					time.Sleep(2 * time.Minute)
					return
				}
				io.WriteString(c, answer)
				if echo {
					io.Copy(c, r)
				}
			}(c)
		}
	}()
	return path, asked
}

func TestDial(t *testing.T) {
	// The guest listens: the connection is handed over with nothing of
	// what follows the answer taken from it.
	path, asked := fakeHypervisor(t, "OK 1073741824\nfirst bytes from the guest", false)
	conn, err := Dial(path, 7, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-asked; got != "CONNECT 7\n" {
		t.Errorf("the request was %q", got)
	}
	rest, _ := io.ReadAll(conn)
	conn.Close()
	if string(rest) != "first bytes from the guest" {
		t.Errorf("after the answer the connection gave %q", rest)
	}

	// Everything else is an error, and none of it can hold Dial for longer
	// than it was given.
	for name, answer := range map[string]string{
		"the guest is not listening":  "",
		"a refusal":                   "ERR no\n",
		"an answer that never ends":   strings.Repeat("O", 500),
		"an answer in the wrong case": "ok 7\n",
		"silence":                     "hang",
	} {
		path, _ := fakeHypervisor(t, answer, false)
		began := time.Now()
		conn, err := Dial(path, 7, 300*time.Millisecond)
		if err == nil {
			conn.Close()
			t.Errorf("%s: Dial succeeded", name)
		}
		// A Dial that did not keep to its limit would wait for the other
		// side, which in the last case says nothing for two minutes. The
		// bound is wide so that a slow machine does not look like that.
		if took := time.Since(began); took > 30*time.Second {
			t.Errorf("%s: Dial took %v with a limit of 300ms", name, took)
		}
	}
	if _, err := Dial(filepath.Join(t.TempDir(), "nothing-here"), 7, 300*time.Millisecond); err == nil {
		t.Error("Dial to a path with no socket succeeded")
	}
}
