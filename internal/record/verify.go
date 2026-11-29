package record

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"polo/internal/canon"
)

// Report is the result of verifying a record. Entries are named by position:
// "seq N" is the entry that must be on line N.
type Report struct {
	OK bool `json:"ok"`
	// Reason says what is wrong, when something is.
	Reason string `json:"reason,omitempty"`
	// Entries is how many entries verified, counted from the first.
	Entries  int64  `json:"entries"`
	LastHash string `json:"last_hash"`
	// FirstBadSeq is the position of the first entry that does not verify.
	FirstBadSeq int64 `json:"first_bad_seq,omitempty"`

	HeadSeq  int64  `json:"head_seq"`
	HeadHash string `json:"head_hash,omitempty"`
	HeadTime string `json:"head_time,omitempty"`
	// Key is the hex of the public key the head was checked against.
	Key string `json:"key,omitempty"`
	// SignatureOK reports whether the head signature verified.
	SignatureOK bool `json:"signature_ok"`

	// UnsignedTail counts entries after the signed head. They link
	// correctly but anyone could have written them.
	UnsignedTail int64 `json:"unsigned_tail,omitempty"`
	// TornBytes is the length of a final line that has no newline.
	TornBytes int64 `json:"torn_bytes,omitempty"`
	// Size is the size of the record file.
	Size int64 `json:"size"`
}

// VerifyDir verifies the record files in dir against pub. If pub is nil the
// public key is read from dir, which only proves that the three files agree
// with each other; an owner who wants more keeps the public key elsewhere.
func VerifyDir(dir string, pub ed25519.PublicKey) Report {
	if pub == nil {
		data, err := os.ReadFile(filepath.Join(dir, PubName))
		if err != nil {
			return Report{Reason: fmt.Sprintf("no public key: %v", err)}
		}
		pub, err = ParsePublicKey(data)
		if err != nil {
			return Report{Reason: fmt.Sprintf("%s: %v", PubName, err)}
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Report{Reason: err.Error()}
	}
	headData, headErr := os.ReadFile(filepath.Join(dir, HeadName))
	if headErr != nil && !errors.Is(headErr, os.ErrNotExist) {
		return Report{Reason: headErr.Error()}
	}
	return Verify(data, headData, pub)
}

// Verify checks a record (the bytes of record.jsonl) and its signed head
// (the bytes of head.json; nil if there is none) against a public key.
func Verify(data, headData []byte, pub ed25519.PublicKey) Report {
	rep := Report{LastHash: ZeroHash, Size: int64(len(data)), Key: hex.EncodeToString(pub)}

	// 1. The chain: every line is a canonical entry whose hash matches its
	// content and whose prev is the hash of the line before.
	hashes := []string{ZeroHash} // hashes[n] is the hash of entry n
	rest := data
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		want := rep.Entries + 1
		if nl < 0 {
			rep.TornBytes = int64(len(rest))
			rep.FirstBadSeq = want
			rep.Reason = fmt.Sprintf("first bad entry: seq %d: the record ends with an incomplete entry of %d bytes", want, len(rest))
			break
		}
		line := rest[:nl]
		rest = rest[nl+1:]
		hash, err := checkLine(line, want, rep.LastHash)
		if err != nil {
			rep.FirstBadSeq = want
			rep.Reason = fmt.Sprintf("first bad entry: seq %d: %v", want, err)
			break
		}
		rep.Entries, rep.LastHash = want, hash
		hashes = append(hashes, hash)
	}
	chainOK := rep.FirstBadSeq == 0

	// 2. The head: signed by the key, and about this chain.
	if headData == nil {
		if rep.Reason == "" {
			rep.Reason = "there is no signed head (" + HeadName + " is missing)"
		}
		return rep
	}
	var head Head
	dec := json.NewDecoder(bytes.NewReader(headData))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&head); err != nil {
		if rep.Reason == "" {
			rep.Reason = fmt.Sprintf("the signed head cannot be read: %v", err)
		}
		return rep
	}
	rep.HeadSeq, rep.HeadHash, rep.HeadTime = head.Seq, head.Hash, head.Time
	sig, err := hex.DecodeString(head.Sig)
	msg, merr := headMessage(head.Seq, head.Hash, head.Time)
	if err != nil || merr != nil || !ed25519.Verify(pub, msg, sig) {
		if rep.Reason == "" {
			rep.Reason = fmt.Sprintf("the head signature does not verify against the public key %s", rep.Key)
		}
		return rep
	}
	rep.SignatureOK = true
	if !chainOK {
		return rep
	}

	switch {
	case head.Seq > rep.Entries:
		rep.Reason = fmt.Sprintf("the signed head is at seq %d but the record ends at seq %d: %d entries were removed after the last signed head",
			head.Seq, rep.Entries, head.Seq-rep.Entries)
	case head.Seq < 0 || hashes[head.Seq] != head.Hash:
		rep.Reason = fmt.Sprintf("entry %d has hash %s but the signed head says %s: the record was rewritten", head.Seq, hashAt(hashes, head.Seq), head.Hash)
	case head.Seq < rep.Entries:
		rep.UnsignedTail = rep.Entries - head.Seq
		rep.Reason = fmt.Sprintf("%d entries after seq %d are not covered by the signed head", rep.UnsignedTail, head.Seq)
	default:
		rep.OK = true
	}
	return rep
}

func hashAt(hashes []string, seq int64) string {
	if seq < 0 || seq >= int64(len(hashes)) {
		return "(none)"
	}
	return hashes[seq]
}

// checkLine verifies one line against its position and the previous hash and
// returns the entry's hash.
func checkLine(line []byte, wantSeq int64, prev string) (string, error) {
	var e Entry
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return "", fmt.Errorf("not a record entry: %v", err)
	}
	if e.Seq != wantSeq {
		return "", fmt.Errorf("the entry says seq %d", e.Seq)
	}
	if e.Prev != prev {
		return "", fmt.Errorf("prev is %s but the entry before it has hash %s", e.Prev, prev)
	}
	// The line must be exactly the canonical encoding of the entry, so that
	// no byte can change without being noticed.
	enc, err := canon.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("not canonical: %v", err)
	}
	if !bytes.Equal(enc, line) {
		return "", errors.New("the line is not the canonical encoding of its entry")
	}
	hash, err := hashBody(body{e.Seq, e.Time, e.Type, e.World, e.Payload, e.Prev})
	if err != nil {
		return "", err
	}
	if hash != e.Hash {
		return "", fmt.Errorf("hash mismatch: the entry says %s, its content hashes to %s", e.Hash, hash)
	}
	return hash, nil
}

// Summary renders a report for people.
func (r Report) Summary() string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "record: %d entries verified (hashes, links and canonical form)\n", r.Entries)
	if r.SignatureOK {
		fmt.Fprintf(&b, "head:   seq %d, hash %s, signed %s; signature valid\n", r.HeadSeq, r.HeadHash, r.HeadTime)
	}
	if r.Key != "" {
		fmt.Fprintf(&b, "key:    ed25519 %s\n", r.Key)
	}
	if r.OK {
		b.WriteString("OK\n")
	} else {
		fmt.Fprintf(&b, "FAILED: %s\n", r.Reason)
	}
	return b.String()
}
