package gate

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

type chunkReader struct {
	data  []byte
	sizes []int
	i     int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := c.sizes[c.i%len(c.sizes)]
	c.i++
	if n > len(c.data) {
		n = len(c.data)
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func (c *chunkReader) Close() error { return nil }

// The replacement works whatever the sizes of the reads, including a secret
// split across many of them.
func TestReplaceReader(t *testing.T) {
	secret, token := "s3cr3t-0123456789abcdef", "sgt_token"
	other, marker := "another-secret-value", "[withheld]"
	input := strings.Repeat("x", 100) + secret + "middle" + other + secret + secret + "tail-" + secret[:10] + "-" + other
	want := strings.ReplaceAll(strings.ReplaceAll(input, secret, token), other, marker)
	reps := []replacement{{[]byte(secret), []byte(token)}, {[]byte(other), []byte(marker)}}
	keep := len(secret) - 1
	for _, sizes := range [][]int{{1}, {2}, {3, 1}, {7}, {5, 11, 2}, {23}, {64}, {1000}} {
		r := &replaceReader{src: &chunkReader{data: []byte(input), sizes: sizes}, reps: reps, keep: keep}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("sizes %v: %v", sizes, err)
		}
		if string(got) != want {
			t.Errorf("sizes %v:\n got %q\nwant %q", sizes, got, want)
		}
		if bytes.Contains(got, []byte(secret)) || bytes.Contains(got, []byte(other)) {
			t.Errorf("sizes %v: a secret came through", sizes)
		}
	}
	// Nothing to replace: the stream is unchanged.
	plain := strings.Repeat("no secrets here ", 50)
	r := &replaceReader{src: &chunkReader{data: []byte(plain), sizes: []int{13}}, reps: reps, keep: keep}
	if got, _ := io.ReadAll(r); string(got) != plain {
		t.Error("a stream without secrets was changed")
	}
}
