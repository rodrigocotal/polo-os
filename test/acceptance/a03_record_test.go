package acceptance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"polo/internal/testbed"
)

// A3 Record. The chain verifies. Changing one byte makes verification fail
// and name the first bad entry. Removing entries after the last signed head
// is detected. The head signature verifies against the exported public key.
//
// The checks below do not reuse polod's verifier: they recompute hashes and
// the signature from the exported files with the standard library, and then
// also require "polo log verify" to agree.

const (
	recordFile = "record.jsonl"
	headFile   = "head.json"
	pubFile    = "record.pub"
)

// exportedRecord starts polod, writes some entries and exports the record.
func exportedRecord(t *testing.T, notes int) (d *testbed.Daemon, dir string) {
	t.Helper()
	d = startDaemon(t)
	for i := 0; i < notes; i++ {
		polo(t, d, "log", "note", fmt.Sprintf("acceptance note %d with \"quotes\", a tab\tand unicode: é ✓", i))
	}
	dir = filepath.Join(newDir(t), "export")
	polo(t, d, "log", "export", "--out", dir)
	for _, f := range []string{recordFile, headFile, pubFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("export is missing %s: %v", f, err)
		}
	}
	return d, dir
}

type recordEntry struct {
	Seq     int64           `json:"seq"`
	Time    string          `json:"time"`
	Type    string          `json:"type"`
	World   string          `json:"world"`
	Payload json.RawMessage `json:"payload"`
	Prev    string          `json:"prev"`
	Hash    string          `json:"hash"`
}

type recordHead struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
	Time string `json:"time"`
	Key  string `json:"key"`
	Sig  string `json:"sig"`
}

func readLines(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("%s does not end with a newline", path)
	}
	return bytes.Split(data[:len(data)-1], []byte("\n"))
}

// independentChainCheck recomputes every hash and link without polod's code.
// Entries are canonical JSON with sorted keys, so "hash" is the first key and
// the hashed bytes are the line with that member removed.
func independentChainCheck(t *testing.T, dir string) []recordEntry {
	t.Helper()
	lines := readLines(t, filepath.Join(dir, recordFile))
	prev := strings.Repeat("0", 64)
	var entries []recordEntry
	for i, line := range lines {
		var e recordEntry
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if e.Seq != int64(i+1) {
			t.Fatalf("line %d has seq %d", i+1, e.Seq)
		}
		if e.Prev != prev {
			t.Fatalf("seq %d: prev is %s, the previous entry's hash is %s", e.Seq, e.Prev, prev)
		}
		prefix := []byte(`{"hash":"` + e.Hash + `",`)
		if !bytes.HasPrefix(line, prefix) {
			t.Fatalf("seq %d: line does not start with its hash member", e.Seq)
		}
		hashed := append([]byte("{"), line[len(prefix):]...)
		sum := sha256.Sum256(hashed)
		if hex.EncodeToString(sum[:]) != e.Hash {
			t.Fatalf("seq %d: hash does not match the entry content", e.Seq)
		}
		if e.Type == "" || e.Time == "" || len(e.Payload) == 0 {
			t.Fatalf("seq %d: missing type, time or payload", e.Seq)
		}
		prev = e.Hash
		entries = append(entries, e)
	}
	return entries
}

func readHead(t *testing.T, dir string) recordHead {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, headFile))
	if err != nil {
		t.Fatal(err)
	}
	var h recordHead
	if err := json.Unmarshal(data, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

func readPub(t *testing.T, path string) ed25519.PublicKey {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("%s is not a PEM public key", path)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("%s is not an Ed25519 key", path)
	}
	return pub
}

// headMessage is what polod signs: a fixed label and the canonical encoding
// of the head's seq, hash and time.
func headMessage(h recordHead) []byte {
	return []byte(fmt.Sprintf("record-head-v1\n{\"hash\":%q,\"seq\":%d,\"time\":%q}", h.Hash, h.Seq, h.Time))
}

func copyExport(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(newDir(t), "copy")
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{recordFile, headFile, pubFile} {
		data, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, f), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func writeLines(t *testing.T, path string, lines [][]byte) {
	t.Helper()
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(l)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestA03_Record_ChainVerifiesAndHeadIsSigned(t *testing.T) {
	d, dir := exportedRecord(t, 12)

	entries := independentChainCheck(t, dir)
	if len(entries) < 13 {
		t.Fatalf("expected at least 13 entries (start + 12 notes), got %d", len(entries))
	}
	if entries[0].Type != "polod.start" {
		t.Errorf("first entry is %q, want polod.start", entries[0].Type)
	}
	notes := 0
	for _, e := range entries {
		if e.Type == "owner.note" {
			notes++
		}
	}
	if notes != 12 {
		t.Errorf("found %d owner.note entries, want 12", notes)
	}

	// The signed head covers the last entry, and the signature verifies
	// against the exported public key.
	head := readHead(t, dir)
	last := entries[len(entries)-1]
	if head.Seq != last.Seq || head.Hash != last.Hash {
		t.Fatalf("head is seq %d hash %s, last entry is seq %d hash %s", head.Seq, head.Hash, last.Seq, last.Hash)
	}
	pub := readPub(t, filepath.Join(dir, pubFile))
	sig, err := hex.DecodeString(head.Sig)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, headMessage(head), sig) {
		t.Fatal("the head signature does not verify against the exported public key")
	}
	if head.Key != hex.EncodeToString(pub) {
		t.Errorf("head names key %s, exported key is %s", head.Key, hex.EncodeToString(pub))
	}

	// polo agrees, both on the exported copy and on the live record.
	out := polo(t, d, "log", "verify", dir)
	if !strings.Contains(out, "OK") {
		t.Fatalf("polo log verify did not report OK:\n%s", out)
	}
	live := polo(t, d, "log", "verify")
	if !strings.Contains(live, "OK") {
		t.Fatalf("polo log verify (live) did not report OK:\n%s", live)
	}
	t.Logf("evidence: %d entries, every hash and link recomputed independently; head seq %d signed by ed25519 key %s…; polo log verify: %s",
		len(entries), head.Seq, head.Key[:16], strings.TrimSpace(lastLine(out)))
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

func TestA03_Record_OneByteChangeNamesFirstBadEntry(t *testing.T) {
	d, dir := exportedRecord(t, 10)
	lines := readLines(t, filepath.Join(dir, recordFile))

	type flip struct {
		line int    // 0-based line to damage
		find string // damage the first byte of this substring; "" means the newline that ends the line
		desc string
	}
	flips := []flip{
		{0, `"type":"polod.start"`, "type of the first entry"},
		{3, `acceptance note`, "payload text"},
		{4, `"hash":"`, "structure of the hash member"},
		{5, `"prev":"`, "structure of the prev member"},
		{6, `"seq":`, "the seq member"},
		{7, `"time":"`, "the time member"},
		{2, ``, "the newline after the entry"},
		{len(lines) - 1, `acceptance note`, "payload of the last entry"},
	}
	checked := 0
	for _, f := range flips {
		for _, delta := range []int{0, 9, 20} { // also bytes inside the hash, prev, seq and time values
			work := copyExport(t, dir)
			data, err := os.ReadFile(filepath.Join(work, recordFile))
			if err != nil {
				t.Fatal(err)
			}
			// Offset of the damaged byte in the file: the start of the line,
			// plus where the substring is, plus delta. Positions past the
			// end of the line belong to another entry and are not used.
			off := 0
			for i := 0; i < f.line; i++ {
				off += len(lines[i]) + 1
			}
			if f.find == "" {
				if delta != 0 {
					continue
				}
				off += len(lines[f.line])
			} else {
				idx := bytes.Index(lines[f.line], []byte(f.find))
				if idx < 0 {
					t.Fatalf("line %d has no %q", f.line+1, f.find)
				}
				if idx+delta >= len(lines[f.line]) {
					continue
				}
				off += idx + delta
			}
			data[off] ^= 0x01
			if err := os.WriteFile(filepath.Join(work, recordFile), data, 0o600); err != nil {
				t.Fatal(err)
			}
			res := d.Owner("log", "verify", work)
			want := fmt.Sprintf("first bad entry: seq %d", f.line+1)
			if res.Code == 0 || !strings.Contains(res.Stdout+res.Stderr, want) {
				t.Errorf("%s (+%d), byte %d flipped: want failure with %q, got exit %d:\n%s%s",
					f.desc, delta, off, want, res.Code, res.Stdout, res.Stderr)
			}
			checked++
		}
	}

	// Every single-byte change in one whole entry is caught and attributed to it.
	target := 4
	start := 0
	for i := 0; i < target; i++ {
		start += len(lines[i]) + 1
	}
	original, err := os.ReadFile(filepath.Join(dir, recordFile))
	if err != nil {
		t.Fatal(err)
	}
	work := copyExport(t, dir)
	want := fmt.Sprintf("first bad entry: seq %d", target+1)
	for off := start; off < start+len(lines[target])+1; off++ {
		data := bytes.Clone(original)
		data[off] ^= 0x04
		if err := os.WriteFile(filepath.Join(work, recordFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
		res := d.Owner("log", "verify", work)
		if res.Code == 0 || !strings.Contains(res.Stdout+res.Stderr, want) {
			t.Fatalf("byte %d of entry %d changed: want failure with %q, got exit %d:\n%s%s",
				off-start, target+1, want, res.Code, res.Stdout, res.Stderr)
		}
		checked++
	}
	t.Logf("evidence: %d single-byte changes, each made polo log verify fail and name the entry that was changed (the last sweep covered all %d bytes of entry %d)",
		checked, len(lines[target])+1, target+1)
}

func TestA03_Record_RemovedEntriesDetected(t *testing.T) {
	d, dir := exportedRecord(t, 10)
	lines := readLines(t, filepath.Join(dir, recordFile))
	head := readHead(t, dir)
	n := len(lines)

	// Remove entries from the end: the signed head still names the old end.
	for _, cut := range []int{1, 3, n} {
		work := copyExport(t, dir)
		writeLines(t, filepath.Join(work, recordFile), lines[:n-cut])
		res := d.Owner("log", "verify", work)
		out := res.Stdout + res.Stderr
		want := fmt.Sprintf("signed head is at seq %d", head.Seq)
		if res.Code == 0 || !strings.Contains(out, want) || !strings.Contains(out, "removed") {
			t.Errorf("last %d entries removed: want failure mentioning %q and removal, got exit %d:\n%s", cut, want, res.Code, out)
		}
	}

	// Remove an entry from the middle: the chain breaks at the next one.
	work := copyExport(t, dir)
	middle := append(append([][]byte{}, lines[:5]...), lines[6:]...)
	writeLines(t, filepath.Join(work, recordFile), middle)
	res := d.Owner("log", "verify", work)
	// Entries are named by position: seq 6 is the first place where the
	// record is wrong, because the line there says it is seq 7.
	if out := res.Stdout + res.Stderr; res.Code == 0 || !strings.Contains(out, "first bad entry: seq 6") || !strings.Contains(out, "says seq 7") {
		t.Errorf("entry 6 removed: want failure naming seq 6 (where an entry that says seq 7 was found), got exit %d:\n%s", res.Code, out)
	}

	// Remove the signed head itself.
	work = copyExport(t, dir)
	os.Remove(filepath.Join(work, headFile))
	res = d.Owner("log", "verify", work)
	if res.Code == 0 {
		t.Errorf("head removed: verification still succeeded:\n%s", res.Stdout)
	}

	// Add an entry with a correct hash and link but without the signing key:
	// it is not covered by the signed head.
	work = copyExport(t, dir)
	lastHash := readHead(t, work).Hash
	body := fmt.Sprintf(`"payload":{"text":"forged"},"prev":"%s","seq":%d,"time":"2030-01-01T00:00:00Z","type":"owner.note","world":""}`, lastHash, n+1)
	sum := sha256.Sum256([]byte("{" + body))
	forged := []byte(`{"hash":"` + hex.EncodeToString(sum[:]) + `",` + body)
	writeLines(t, filepath.Join(work, recordFile), append(append([][]byte{}, lines...), forged))
	res = d.Owner("log", "verify", work)
	if out := res.Stdout + res.Stderr; res.Code == 0 || !strings.Contains(out, "not covered by the signed head") {
		t.Errorf("forged entry appended: want failure, got exit %d:\n%s", res.Code, out)
	}
	t.Logf("evidence: removing 1, 3 or all %d entries after the signed head, removing an entry from the middle, removing the head and appending an unsigned entry were all detected", n)
}

func TestA03_Record_HeadSignatureChecksAgainstExportedKey(t *testing.T) {
	d, dir := exportedRecord(t, 5)

	// The right key verifies.
	out := polo(t, d, "log", "verify", dir, "--pubkey", filepath.Join(dir, pubFile))
	if !strings.Contains(out, "OK") {
		t.Fatalf("verify with the exported key: %s", out)
	}

	// Any other key does not.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(otherPub)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(newDir(t), "other.pub")
	if err := os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	res := d.Owner("log", "verify", dir, "--pubkey", other)
	if res.Code == 0 || !strings.Contains(res.Stdout+res.Stderr, "signature") {
		t.Errorf("verify with a different key: want a signature failure, got exit %d:\n%s%s", res.Code, res.Stdout, res.Stderr)
	}

	// A head whose content was edited no longer matches its signature.
	work := copyExport(t, dir)
	head := readHead(t, work)
	head.Time = "2001-01-01T00:00:00Z"
	edited, _ := json.Marshal(head)
	if err := os.WriteFile(filepath.Join(work, headFile), edited, 0o600); err != nil {
		t.Fatal(err)
	}
	res = d.Owner("log", "verify", work)
	if res.Code == 0 || !strings.Contains(res.Stdout+res.Stderr, "signature") {
		t.Errorf("edited head: want a signature failure, got exit %d:\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	t.Log("evidence: the head verifies with the exported key, fails with a freshly generated key, and fails after the head is edited")
}

func TestA03_Record_ContinuesAcrossRestart(t *testing.T) {
	d := startDaemon(t)
	polo(t, d, "log", "note", "before restart")
	pubBefore := polo(t, d, "log", "pubkey")
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	polo(t, d, "log", "note", "after restart")
	if pubAfter := polo(t, d, "log", "pubkey"); pubAfter != pubBefore {
		t.Fatal("polod created a new signing key on restart")
	}

	dir := filepath.Join(newDir(t), "export")
	polo(t, d, "log", "export", "--out", dir)
	entries := independentChainCheck(t, dir)
	var types []string
	for _, e := range entries {
		types = append(types, e.Type)
	}
	got := strings.Join(types, " ")
	want := "polod.start owner.note polod.stop polod.start owner.note"
	if got != want {
		t.Fatalf("entry types across a restart:\n got %s\nwant %s", got, want)
	}
	if out := polo(t, d, "log", "verify", dir); !strings.Contains(out, "OK") {
		t.Fatal(out)
	}
	t.Logf("evidence: one chain of %d entries across a restart (%s), same signing key", len(entries), got)
}
