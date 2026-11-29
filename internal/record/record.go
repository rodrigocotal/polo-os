// Package record is the append-only, hash-chained, signed log that polod
// writes and nothing else can.
//
// The record is a JSON Lines file. Each line is one entry in canonical JSON
// (package canon):
//
//	{"hash":"…","payload":{…},"prev":"…","seq":7,"time":"…","type":"…","world":"…"}
//
// "hash" is the SHA-256 of the canonical encoding of the entry without its
// "hash" member, and "prev" is the hash of the entry before it (64 zeros for
// the first). After every append polod signs the head of the chain (seq,
// hash, time) with its Ed25519 key and replaces head.json. The head therefore
// always covers the last entry, and removing any entry is visible to anyone
// who has the head and the public key.
package record

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"polo/internal/canon"
)

// File names inside a record directory or an export.
const (
	FileName = "record.jsonl"
	HeadName = "head.json"
	PubName  = "record.pub"
)

// headLabel separates head signatures from any other use of the key.
const headLabel = "record-head-v1\n"

// ZeroHash is the "prev" of the first entry and the hash of an empty record.
var ZeroHash = strings.Repeat("0", 64)

// Entry is one line of the record.
type Entry struct {
	Seq     int64           `json:"seq"`
	Time    string          `json:"time"`
	Type    string          `json:"type"`
	World   string          `json:"world"`
	Payload json.RawMessage `json:"payload"`
	Prev    string          `json:"prev"`
	Hash    string          `json:"hash"`
}

// Head is the signed statement about the end of the chain.
type Head struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
	Time string `json:"time"`
	Key  string `json:"key"` // hex of the Ed25519 public key that signed
	Sig  string `json:"sig"` // hex of the signature
}

// body is the part of an entry that is hashed.
type body struct {
	Seq     int64           `json:"seq"`
	Time    string          `json:"time"`
	Type    string          `json:"type"`
	World   string          `json:"world"`
	Payload json.RawMessage `json:"payload"`
	Prev    string          `json:"prev"`
}

// hashBody returns the canonical bytes that are hashed, and their hash.
func hashBody(b body) (string, error) {
	enc, err := canon.Marshal(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(enc)
	return hex.EncodeToString(sum[:]), nil
}

// headMessage is what is signed for a head.
func headMessage(seq int64, hash, when string) ([]byte, error) {
	enc, err := canon.Marshal(struct {
		Seq  int64  `json:"seq"`
		Hash string `json:"hash"`
		Time string `json:"time"`
	}{seq, hash, when})
	if err != nil {
		return nil, err
	}
	return append([]byte(headLabel), enc...), nil
}

// Log is an open record. It is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	dir  string
	f    *os.File
	size int64
	seq  int64
	last string
	head Head
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	// forbidden holds byte strings that must never be written: the real
	// values of vault secrets, in raw and in JSON-escaped form.
	forbidden [][]byte
	redacted  int64
	now       func() time.Time
}

// LoadOrCreateKey reads the Ed25519 signing key at path, creating it (mode
// 0600) if it does not exist. It reports whether the key was created.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, false, fmt.Errorf("%s: not a PEM file", path)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		priv, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, false, fmt.Errorf("%s: not an Ed25519 key", path)
		}
		return priv, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, false, err
	}
	if err := writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, false, err
	}
	return priv, true, nil
}

// EncodePublicKey returns the PEM form of a public key.
func EncodePublicKey(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePublicKey reads the PEM form of a public key.
func ParsePublicKey(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("not a PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 public key")
	}
	return pub, nil
}

// Open opens the record in dir for appending, creating it if needed.
//
// An existing record is verified in full first. polod never writes to a
// record that does not verify: Open returns an error instead. The single
// exception is the trace of an unclean stop, where the last entry reached the
// disk and its signed head did not; that entry is kept and the recovery is
// itself recorded.
func Open(dir string, priv ed25519.PrivateKey) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{dir: dir, priv: priv, pub: priv.Public().(ed25519.PublicKey), last: ZeroHash, now: time.Now}

	pubPEM, err := EncodePublicKey(l.pub)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(dir, PubName), pubPEM, 0o644); err != nil {
		return nil, err
	}

	path := filepath.Join(dir, FileName)
	_, statErr := os.Stat(path)
	_, headErr := os.Stat(filepath.Join(dir, HeadName))
	fresh := errors.Is(statErr, os.ErrNotExist) && errors.Is(headErr, os.ErrNotExist)

	var recover *Report
	if !fresh {
		rep := VerifyDir(dir, l.pub)
		switch {
		case rep.OK:
		case rep.UnsignedTail == 1 || rep.TornBytes > 0:
			recover = &rep
		default:
			return nil, fmt.Errorf("the record in %s does not verify and polod will not write to it: %s", dir, rep.Reason)
		}
		l.seq, l.last = rep.Entries, rep.LastHash
		if rep.TornBytes > 0 {
			// A final line without its newline is a write that never
			// completed and was never signed. Cut it off.
			if err := os.Truncate(path, rep.Size-rep.TornBytes); err != nil {
				return nil, err
			}
		}
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	l.f, l.size = f, st.Size()

	if fresh {
		// Sign the empty chain, so that a missing head is always damage.
		if err := l.signHead(); err != nil {
			f.Close()
			return nil, err
		}
	}
	if recover != nil {
		payload := map[string]any{
			"unsigned_entries": recover.UnsignedTail,
			"torn_bytes":       recover.TornBytes,
			"signed_head_seq":  recover.HeadSeq,
			"note":             "polod stopped between writing an entry and signing the head; the entry was kept",
		}
		if _, err := l.Append("record.recover", "", payload); err != nil {
			f.Close()
			return nil, err
		}
	}
	return l, nil
}

// Forbid registers a byte string that must never appear in the record. The
// vault registers every real secret value. An entry that would contain one is
// written with its payload replaced by a redaction notice.
func (l *Log) Forbid(secret string) {
	if len(secret) < 4 {
		return // too short to match reliably; the vault refuses such secrets
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.forbidden = append(l.forbidden, []byte(secret))
	if esc, err := canon.String(secret); err == nil {
		inner := esc[1 : len(esc)-1]
		if inner != secret {
			l.forbidden = append(l.forbidden, []byte(inner))
		}
	}
}

func (l *Log) containsForbidden(data []byte) bool {
	for _, s := range l.forbidden {
		if bytes.Contains(data, s) {
			return true
		}
	}
	return false
}

// Append writes one entry and signs the new head. The entry is on disk and
// covered by the signed head when Append returns without error.
func (l *Log) Append(typ, world string, payload any) (Entry, error) {
	if typ == "" {
		return Entry{}, errors.New("record: entry type is empty")
	}
	if payload == nil {
		payload = map[string]any{}
	}
	pj, err := canon.Marshal(payload)
	if err != nil {
		return Entry{}, fmt.Errorf("record: payload of %s: %w", typ, err)
	}
	if len(pj) == 0 || pj[0] != '{' {
		return Entry{}, fmt.Errorf("record: payload of %s is not an object", typ)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return Entry{}, errors.New("record: closed")
	}

	if l.containsForbidden(pj) || l.containsForbidden([]byte(typ)) || l.containsForbidden([]byte(world)) {
		// Defence in depth: callers never put secret values in payloads,
		// and if one slips through it still does not reach the disk.
		l.redacted++
		pj, _ = canon.Marshal(map[string]any{
			"redacted": true,
			"reason":   "the payload contained a vault secret and was withheld",
		})
		if l.containsForbidden([]byte(typ)) {
			typ = "record.redacted"
		}
		if l.containsForbidden([]byte(world)) {
			world = ""
		}
	}

	e := Entry{
		Seq:     l.seq + 1,
		Time:    l.now().UTC().Format(time.RFC3339Nano),
		Type:    typ,
		World:   world,
		Payload: pj,
		Prev:    l.last,
	}
	e.Hash, err = hashBody(body{e.Seq, e.Time, e.Type, e.World, e.Payload, e.Prev})
	if err != nil {
		return Entry{}, err
	}
	line, err := canon.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	line = append(line, '\n')

	if n, err := l.f.Write(line); err != nil {
		if n > 0 {
			// Do not leave half an entry behind.
			l.f.Truncate(l.size)
		}
		return Entry{}, fmt.Errorf("record: append: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return Entry{}, fmt.Errorf("record: sync: %w", err)
	}
	l.size += int64(len(line))
	l.seq, l.last = e.Seq, e.Hash

	if err := l.signHead(); err != nil {
		return e, fmt.Errorf("record: entry %d is written but its head is not signed: %w", e.Seq, err)
	}
	return e, nil
}

// signHead signs the current end of the chain and replaces head.json.
// The caller holds l.mu (or is Open).
func (l *Log) signHead() error {
	when := l.now().UTC().Format(time.RFC3339Nano)
	msg, err := headMessage(l.seq, l.last, when)
	if err != nil {
		return err
	}
	h := Head{
		Seq:  l.seq,
		Hash: l.last,
		Time: when,
		Key:  hex.EncodeToString(l.pub),
		Sig:  hex.EncodeToString(ed25519.Sign(l.priv, msg)),
	}
	data, err := canon.Marshal(h)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(l.dir, HeadName), append(data, '\n'), 0o644); err != nil {
		return err
	}
	l.head = h
	return nil
}

// Head returns the current signed head.
func (l *Log) Head() Head {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head
}

// Seq returns the sequence number of the last entry.
func (l *Log) Seq() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}

// Redacted returns how many payloads were withheld because they contained a
// vault secret. It should stay at zero.
func (l *Log) Redacted() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.redacted
}

// PublicKeyPEM returns the public half of the signing key.
func (l *Log) PublicKeyPEM() []byte {
	out, _ := EncodePublicKey(l.pub)
	return out
}

// Snapshot returns a consistent copy of the record, its signed head and the
// public key, as they are at one moment.
func (l *Log) Snapshot() (recordData, headData, pubPEM []byte, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	recordData, err = os.ReadFile(filepath.Join(l.dir, FileName))
	if err != nil {
		return nil, nil, nil, err
	}
	if int64(len(recordData)) > l.size {
		recordData = recordData[:l.size]
	}
	headData, err = os.ReadFile(filepath.Join(l.dir, HeadName))
	if err != nil {
		return nil, nil, nil, err
	}
	return recordData, headData, l.PublicKeyPEM(), nil
}

// Tail returns the last n entries.
func (l *Log) Tail(n int) ([]Entry, error) {
	data, _, _, err := l.Snapshot()
	if err != nil {
		return nil, err
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if len(data) == 0 {
		lines = nil
	}
	if n > 0 && len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := make([]Entry, 0, len(lines))
	for _, line := range lines {
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// Close closes the record file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// writeFileAtomic writes data to a temporary file in the same directory,
// syncs it and renames it over path.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
