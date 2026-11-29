package daemon

import (
	"archive/tar"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"polo/internal/record"
)

func (d *Daemon) logRoutes() {
	d.mux.HandleFunc("POST /v1/log/note", handler(d.ownerLogNote))
	d.mux.HandleFunc("GET /v1/log/tail", handler(d.ownerLogTail))
	d.mux.HandleFunc("GET /v1/log/head", handler(d.ownerLogHead))
	d.mux.HandleFunc("GET /v1/log/pubkey", d.ownerLogPubkey)
	d.mux.HandleFunc("GET /v1/log/export", d.ownerLogExport)
}

// ownerLogNote lets the owner write a remark into the record.
func (d *Daemon) ownerLogNote(r *http.Request) (any, error) {
	var in struct {
		Text string `json:"text"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if in.Text == "" || len(in.Text) > 4096 || !utf8.ValidString(in.Text) {
		return nil, errBadRequest("a note is 1 to 4096 bytes of UTF-8 text")
	}
	e, err := d.rec.Append("owner.note", "", map[string]any{"text": in.Text})
	if err != nil {
		return nil, err
	}
	return map[string]any{"seq": e.Seq, "hash": e.Hash}, nil
}

func (d *Daemon) ownerLogTail(r *http.Request) (any, error) {
	n := 20
	if s := r.URL.Query().Get("n"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 || v > 100000 {
			return nil, errBadRequest("n must be between 0 and 100000")
		}
		n = v
	}
	entries, err := d.rec.Tail(n)
	if err != nil {
		return nil, err
	}
	return map[string]any{"entries": entries}, nil
}

func (d *Daemon) ownerLogHead(r *http.Request) (any, error) {
	return d.rec.Head(), nil
}

func (d *Daemon) ownerLogPubkey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(d.rec.PublicKeyPEM())
}

// ownerLogExport streams a tar archive with the record, its signed head and
// the public key, all taken at the same moment.
func (d *Daemon) ownerLogExport(w http.ResponseWriter, r *http.Request) {
	data, head, pub, err := d.rec.Snapshot()
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-tar")
	tw := tar.NewWriter(w)
	now := time.Now()
	for _, f := range []struct {
		name string
		data []byte
	}{
		{record.FileName, data},
		{record.HeadName, head},
		{record.PubName, pub},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data)), ModTime: now}); err != nil {
			return
		}
		if _, err := tw.Write(f.data); err != nil {
			return
		}
	}
	tw.Close()
}
