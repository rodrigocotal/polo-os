package journal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"polo/internal/connector"
)

// fakeRecord stands in for the record: it hands out positions and remembers
// what was written.
type fakeRecord struct {
	seq   int64
	types []string
	fail  bool
}

func (r *fakeRecord) append(typ, world string, payload map[string]any) (int64, error) {
	if r.fail {
		return 0, errors.New("the record is closed")
	}
	r.seq++
	r.types = append(r.types, typ)
	return r.seq, nil
}

func TestAddUpdateAndOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	rec := &fakeRecord{seq: 10}
	j, err := Open(path, rec.append)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := j.Add(Effect{World: "home", Via: "connector", Connector: "mail", Action: "create_draft", Class: connector.Reversible, Status: Done,
		Method: "POST", Host: "mail.example.test", Port: 443, Path: "/v1/drafts", Inverse: &connector.Inverse{Method: "DELETE", Path: "/v1/drafts/d-1"}})
	if err != nil {
		t.Fatal(err)
	}
	held, _ := j.Add(Effect{World: "home", Class: connector.Final, Status: Held, OutboxID: "ob-1"})
	other, _ := j.Add(Effect{World: "other", Class: connector.Refundable, Status: Done})
	if draft.ID != "ef-1" || held.ID != "ef-2" || other.ID != "ef-3" {
		t.Fatalf("ids: %s %s %s", draft.ID, held.ID, other.ID)
	}
	if draft.RecordSeq != 11 || held.RecordSeq != 12 || draft.Time == "" {
		t.Fatalf("an effect takes its position from the record: %+v %+v", draft, held)
	}

	// Since: only this world, only after the position, newest first.
	if got := j.Since("home", 10); len(got) != 2 || got[0].ID != held.ID || got[1].ID != draft.ID {
		t.Fatalf("Since(home, 10): %+v", got)
	}
	if got := j.Since("home", 11); len(got) != 1 || got[0].ID != held.ID {
		t.Fatalf("Since(home, 11): %+v", got)
	}
	if got := j.Since("home", 12); len(got) != 0 {
		t.Fatalf("Since(home, 12): %+v", got)
	}
	if got := j.Effects(""); len(got) != 3 || got[0].ID != draft.ID {
		t.Fatalf("Effects: %+v", got)
	}
	if got := j.Effects("other"); len(got) != 1 {
		t.Fatalf("Effects(other): %+v", got)
	}
	if e, ok := j.ByOutbox("ob-1"); !ok || e.ID != held.ID {
		t.Fatalf("ByOutbox: %+v %v", e, ok)
	}
	if _, ok := j.ByOutbox("ob-9"); ok {
		t.Fatal("ByOutbox found an item that does not exist")
	}

	if err := j.Update(held.ID, Delivered, 201, ""); err != nil {
		t.Fatal(err)
	}
	if err := j.Update(draft.ID, Reversed, 0, "undone"); err != nil {
		t.Fatal(err)
	}
	if err := j.Update("ef-99", Done, 0, ""); err == nil {
		t.Fatal("an unknown effect was updated")
	}

	// Everything is in the record, and survives a restart.
	want := []string{"journal.effect", "journal.effect", "journal.effect", "journal.update", "journal.update"}
	if len(rec.types) != len(want) {
		t.Fatalf("record entries: %v", rec.types)
	}
	for i := range want {
		if rec.types[i] != want[i] {
			t.Fatalf("record entries: %v", rec.types)
		}
	}
	j2, err := Open(path, rec.append)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := j2.Get(held.ID)
	if !ok || e.Status != Delivered || e.HTTPStatus != 201 || e.Updated == "" {
		t.Fatalf("after a restart: %+v", e)
	}
	d, _ := j2.Get(draft.ID)
	if d.Status != Reversed || d.Note != "undone" || d.Inverse == nil || d.Inverse.Path != "/v1/drafts/d-1" {
		t.Fatalf("after a restart: %+v", d)
	}
	next, _ := j2.Add(Effect{World: "home", Class: connector.Final, Status: Done})
	if next.ID != "ef-4" {
		t.Fatalf("ids are not reused after a restart: %s", next.ID)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the journal file: %v %v", st, err)
	}
}

// No record, no effect: if the record cannot be written, the journal does
// not pretend.
func TestNoRecordNoEffect(t *testing.T) {
	rec := &fakeRecord{}
	j, err := Open(filepath.Join(t.TempDir(), "journal.json"), rec.append)
	if err != nil {
		t.Fatal(err)
	}
	e, err := j.Add(Effect{World: "home", Class: connector.Final, Status: Held})
	if err != nil {
		t.Fatal(err)
	}
	rec.fail = true
	if _, err := j.Add(Effect{World: "home", Class: connector.Final, Status: Done}); err == nil {
		t.Fatal("an effect was journalled without a record entry")
	}
	if err := j.Update(e.ID, Delivered, 200, ""); err == nil {
		t.Fatal("an effect was updated without a record entry")
	}
	if got := j.Effects(""); len(got) != 1 || got[0].Status != Held {
		t.Fatalf("the journal after record failures: %+v", got)
	}
	rec.fail = false
	next, err := j.Add(Effect{World: "home", Class: connector.Final, Status: Done})
	if err != nil || next.ID != "ef-2" {
		t.Fatalf("after the record came back: %+v %v", next, err)
	}
}

func TestOpenRefusesADamagedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, (&fakeRecord{}).append); err == nil {
		t.Fatal("a damaged journal was opened as if it were empty")
	}
}
