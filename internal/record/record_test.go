package record

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newLog(t *testing.T) (*Log, string, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	priv, created, err := LoadOrCreateKey(filepath.Join(dir, "key.pem"))
	if err != nil || !created {
		t.Fatalf("LoadOrCreateKey: created=%v err=%v", created, err)
	}
	rdir := filepath.Join(dir, "record")
	l, err := Open(rdir, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, rdir, priv
}

func fill(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := l.Append("test.entry", "home", map[string]any{"i": i, "text": fmt.Sprintf("entry %d \"é\"\n", i)}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAppendAndVerify(t *testing.T) {
	l, dir, priv := newLog(t)
	if rep := VerifyDir(dir, nil); !rep.OK || rep.Entries != 0 {
		t.Fatalf("empty record: %+v", rep)
	}
	fill(t, l, 25)
	rep := VerifyDir(dir, priv.Public().(ed25519.PublicKey))
	if !rep.OK || rep.Entries != 25 || rep.HeadSeq != 25 || !rep.SignatureOK {
		t.Fatalf("report: %+v", rep)
	}
	if l.Head().Seq != 25 || l.Seq() != 25 {
		t.Fatalf("head %d seq %d", l.Head().Seq, l.Seq())
	}
	tail, err := l.Tail(3)
	if err != nil || len(tail) != 3 || tail[2].Seq != 25 {
		t.Fatalf("tail: %v %v", tail, err)
	}
}

func TestKeyIsStableAndPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.pem")
	a, created, err := LoadOrCreateKey(path)
	if err != nil || !created {
		t.Fatal(err)
	}
	b, created, err := LoadOrCreateKey(path)
	if err != nil || created {
		t.Fatalf("second load: created=%v err=%v", created, err)
	}
	if !a.Equal(b) {
		t.Fatal("key changed between loads")
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode is %v, want 0600", st.Mode().Perm())
	}
}

// Every possible single-bit change in the record file is detected, and the
// first bad entry is the one that holds the changed byte.
func TestEverySingleBitFlipIsDetected(t *testing.T) {
	l, _, priv := newLog(t)
	fill(t, l, 6)
	pub := priv.Public().(ed25519.PublicKey)
	data, head, _, err := l.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	// Which entry each byte belongs to.
	owner := make([]int64, len(data))
	seq := int64(1)
	for i, c := range data {
		owner[i] = seq
		if c == '\n' {
			seq++
		}
	}
	flips := 0
	for i := range data {
		for bit := 0; bit < 8; bit++ {
			mutated := bytes.Clone(data)
			mutated[i] ^= 1 << bit
			rep := Verify(mutated, head, pub)
			if rep.OK {
				t.Fatalf("flipping bit %d of byte %d went unnoticed", bit, i)
			}
			if rep.FirstBadSeq != owner[i] {
				t.Fatalf("flipping bit %d of byte %d (entry %d): first bad entry reported as %d: %s", bit, i, owner[i], rep.FirstBadSeq, rep.Reason)
			}
			flips++
		}
	}
	t.Logf("%d single-bit flips over %d bytes, all detected and attributed", flips, len(data))
}

func TestTruncationAndRewriteDetected(t *testing.T) {
	l, _, priv := newLog(t)
	fill(t, l, 8)
	pub := priv.Public().(ed25519.PublicKey)
	data, head, _, _ := l.Snapshot()
	lines := bytes.SplitAfter(data, []byte("\n"))
	lines = lines[:len(lines)-1]

	join := func(ls [][]byte) []byte { return bytes.Join(ls, nil) }

	for cut := 1; cut <= 8; cut++ {
		rep := Verify(join(lines[:8-cut]), head, pub)
		if rep.OK || !strings.Contains(rep.Reason, "removed after the last signed head") {
			t.Errorf("cut %d: %+v", cut, rep)
		}
	}
	// A missing head, and a head for another chain.
	if rep := Verify(data, nil, pub); rep.OK || !strings.Contains(rep.Reason, "no signed head") {
		t.Errorf("missing head: %+v", rep)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if rep := Verify(data, head, otherPub); rep.OK || rep.SignatureOK || !strings.Contains(rep.Reason, "signature") {
		t.Errorf("wrong key: %+v", rep)
	}
	// An old head with a longer record: the tail is not covered.
	fill(t, l, 2)
	longer, _, _, _ := l.Snapshot()
	if rep := Verify(longer, head, pub); rep.OK || rep.UnsignedTail != 2 {
		t.Errorf("unsigned tail: %+v", rep)
	}
	// Swapping two entries breaks the chain at the first of them.
	swapped := append([][]byte{}, lines...)
	swapped[2], swapped[3] = swapped[3], swapped[2]
	if rep := Verify(join(swapped), head, pub); rep.OK || rep.FirstBadSeq != 3 {
		t.Errorf("swap: %+v", rep)
	}
}

func TestReopenContinuesChain(t *testing.T) {
	l, dir, priv := newLog(t)
	fill(t, l, 3)
	l.Close()
	l2, err := Open(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	fill(t, l2, 2)
	if rep := VerifyDir(dir, nil); !rep.OK || rep.Entries != 5 {
		t.Fatalf("after reopen: %+v", rep)
	}
}

func TestOpenRefusesDamagedRecord(t *testing.T) {
	l, dir, priv := newLog(t)
	fill(t, l, 4)
	l.Close()
	path := filepath.Join(dir, FileName)
	data, _ := os.ReadFile(path)

	// Damage in the middle.
	bad := bytes.Clone(data)
	bad[len(bad)/2] ^= 0x20
	os.WriteFile(path, bad, 0o600)
	if _, err := Open(dir, priv); err == nil {
		t.Fatal("Open accepted a damaged record")
	}
	// Truncation.
	lines := bytes.SplitAfter(data, []byte("\n"))
	os.WriteFile(path, bytes.Join(lines[:2], nil), 0o600)
	if _, err := Open(dir, priv); err == nil {
		t.Fatal("Open accepted a truncated record")
	}
	// A missing head.
	os.WriteFile(path, data, 0o600)
	headPath := filepath.Join(dir, HeadName)
	head, _ := os.ReadFile(headPath)
	os.Remove(headPath)
	if _, err := Open(dir, priv); err == nil {
		t.Fatal("Open accepted a record without its head")
	}
	// Restored: opens again.
	os.WriteFile(headPath, head, 0o644)
	l2, err := Open(dir, priv)
	if err != nil {
		t.Fatalf("restored record: %v", err)
	}
	l2.Close()
}

func TestRecoversFromUncleanStop(t *testing.T) {
	l, dir, priv := newLog(t)
	fill(t, l, 3)
	oldHead, _ := os.ReadFile(filepath.Join(dir, HeadName))
	fill(t, l, 1) // entry 4, whose head we then lose
	l.Close()
	os.WriteFile(filepath.Join(dir, HeadName), oldHead, 0o644)
	// And a torn write after it.
	f, _ := os.OpenFile(filepath.Join(dir, FileName), os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString(`{"hash":"abc","payl`)
	f.Close()

	l2, err := Open(dir, priv)
	if err != nil {
		t.Fatalf("Open after an unclean stop: %v", err)
	}
	defer l2.Close()
	rep := VerifyDir(dir, nil)
	if !rep.OK || rep.Entries != 5 {
		t.Fatalf("after recovery: %+v", rep)
	}
	tail, _ := l2.Tail(1)
	if tail[0].Type != "record.recover" {
		t.Fatalf("last entry is %s, want record.recover", tail[0].Type)
	}

	// Two unsigned entries are not an unclean stop: polod signs every append.
	l2.Close()
	fill2, _ := Open(dir, priv)
	fill(t, fill2, 2)
	fill2.Close()
	os.WriteFile(filepath.Join(dir, HeadName), oldHead, 0o644)
	if _, err := Open(dir, priv); err == nil {
		t.Fatal("Open accepted several unsigned entries")
	}
}

func TestForbiddenSecretsNeverReachTheDisk(t *testing.T) {
	l, dir, _ := newLog(t)
	secret := "s3cr3t-" + "value-with-\"quote\"-and-\\slash"
	l.Forbid(secret)
	if _, err := l.Append("gate.decision", "home", map[string]any{"header": "Bearer " + secret}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append("gate.decision", "home", map[string]any{"nested": []any{map[string]any{"deep": secret}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append("ok.entry", "home", map[string]any{"fine": "nothing secret"}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, FileName))
	if bytes.Contains(data, []byte("s3cr3t-")) || bytes.Contains(data, []byte("value-with")) {
		t.Fatalf("secret material in the record:\n%s", data)
	}
	if l.Redacted() != 2 {
		t.Fatalf("redacted = %d, want 2", l.Redacted())
	}
	if !bytes.Contains(data, []byte(`"redacted":true`)) || !bytes.Contains(data, []byte("nothing secret")) {
		t.Fatalf("unexpected record content:\n%s", data)
	}
	if rep := VerifyDir(dir, nil); !rep.OK {
		t.Fatalf("record with redactions does not verify: %+v", rep)
	}
}

func TestPayloadMustBeAnObjectOfIntegersAndStrings(t *testing.T) {
	l, _, _ := newLog(t)
	if _, err := l.Append("x", "", []int{1}); err == nil {
		t.Error("array payload accepted")
	}
	if _, err := l.Append("x", "", map[string]any{"f": 1.5}); err == nil {
		t.Error("float payload accepted")
	}
	if _, err := l.Append("", "", nil); err == nil {
		t.Error("empty type accepted")
	}
	if _, err := l.Append("x", "", nil); err != nil {
		t.Errorf("nil payload: %v", err)
	}
}
