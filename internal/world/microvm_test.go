package world

import (
	"strings"
	"testing"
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
	if len(b.buf) != 64 {
		t.Fatalf("the buffer holds %d bytes, want its limit of 64", len(b.buf))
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
}

func TestVMMIDIsOutsideTheWorldsIDs(t *testing.T) {
	if VMMID < IDBase+IDCount {
		t.Fatalf("the VM monitor's id %d lies inside the range of the worlds' ids (%d to %d)", VMMID, IDBase, IDBase+IDCount-1)
	}
}
