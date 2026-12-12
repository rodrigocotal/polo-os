package world

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The tail of what a VM's console or its host processes said is shown to
// the owner when a start fails. It was written by programs that work for
// the guest: it is bounded, and nothing in it can drive a terminal.
func TestTailBufferIsBoundedAndSafeToShow(t *testing.T) {
	b := &tailBuffer{max: 64}
	for i := 0; i < 100; i++ {
		if n, err := b.Write([]byte("0123456789")); n != 10 || err != nil {
			t.Fatal(n, err)
		}
	}
	if got := b.bytes(); len(got) != 64 || len(b.ring) != 64 {
		t.Fatalf("the buffer holds %d bytes in a ring of %d, want its limit of 64", len(got), len(b.ring))
	}
	if got := b.text(1000); len(got) != 64 || !strings.HasSuffix(got, "0123456789") {
		t.Errorf("text: %q", got)
	}
	if got := b.text(5); got != "56789" {
		t.Errorf("the last five bytes: %q", got)
	}

	b = &tailBuffer{max: 1 << 10}
	b.Write([]byte("line one\r\n\x1b[2J\x1b]0;title\x07line two\x00\x7f \xff\xfe \u009b31m end\n"))
	got := b.text(1 << 10)
	for _, bad := range []string{"\x1b", "\x07", "\x00", "\x7f", "\r", "\u009b", "\xff"} {
		if strings.Contains(got, bad) {
			t.Errorf("the text still holds %q: %q", bad, got)
		}
	}
	if !strings.Contains(got, "line one") || !strings.Contains(got, "line two") || !strings.Contains(got, "\n") || !strings.HasSuffix(got, "end") {
		t.Errorf("the readable part was lost: %q", got)
	}
	if (&tailBuffer{max: 8}).text(100) != "" {
		t.Error("an empty buffer has text")
	}

	// Whatever the sizes of the writes, what is kept is the end of what
	// was written, in order.
	var all []byte
	b = &tailBuffer{max: 37}
	for i, size := range []int{1, 5, 36, 37, 38, 0, 3, 100, 7, 37, 1, 1, 74, 2} {
		chunk := make([]byte, size)
		for j := range chunk {
			chunk[j] = byte('a' + (i*7+j)%26)
		}
		b.Write(chunk)
		all = append(all, chunk...)
		want := all
		if len(want) > 37 {
			want = want[len(want)-37:]
		}
		if got := b.bytes(); string(got) != string(want) {
			t.Fatalf("after write %d of %d bytes the buffer holds %q, want %q", i, size, got, want)
		}
	}
}

// What a world's host processes print is read at polod's pace, not theirs.
func TestTailBufferDrainsAtItsOwnPace(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	b := &tailBuffer{max: 1 << 10}
	done := make(chan struct{})
	go func() {
		b.drain(r)
		close(done)
	}()
	// A writer that writes as fast as it can for a while.
	written := 0
	stop := time.Now().Add(300 * time.Millisecond)
	chunk := []byte(strings.Repeat("x", 4096))
	for time.Now().Before(stop) {
		w.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
		n, _ := w.Write(chunk)
		written += n
	}
	w.SetWriteDeadline(time.Time{})
	w.Write([]byte("the end"))
	w.Close()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("drain did not end when the writer did")
	}
	// At most one read of drainChunk bytes per pause, plus what a pipe holds.
	limit := int(300*time.Millisecond/drainPause+2)*drainChunk + 1<<20
	if written > limit {
		t.Errorf("the writer got %d bytes through in 300ms; polod reads at most about %d", written, limit)
	}
	if got := b.text(100); !strings.HasSuffix(got, "the end") {
		t.Errorf("the end of what was written is not what is kept: %q", got)
	}
}

func TestVMMIDIsOutsideTheWorldsIDs(t *testing.T) {
	if VMMID < IDBase+IDCount {
		t.Fatalf("the VM monitor's id %d lies inside the range of the worlds' ids (%d to %d)", VMMID, IDBase, IDBase+IDCount-1)
	}
}
