package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// harness is an outbox with hooks that count.
type harness struct {
	t       *testing.T
	path    string
	o       *Outbox
	sent    atomic.Int64
	paused  atomic.Bool
	mu      sync.Mutex
	changes []string
	// sentAt holds the time of every delivery attempt.
	sentAt []time.Time
	// deliver, if set, replaces the default "it worked" outcome.
	deliver func(n int64, it Item) Outcome
}

// These tests must not depend on how fast the machine is. Where a test
// expects something to happen, it runs the delivery loop until it has
// happened (runUntil), however long that takes within reason. Where it
// expects something not to happen before a certain time, it compares clock
// readings and does not count on having looked early enough. Only where
// nothing must happen at all does it simply watch for a while (run): being
// slow cannot make such a check fail.
const patience = 60 * time.Second

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, path: filepath.Join(t.TempDir(), "outbox.json")}
	h.open()
	return h
}

func (h *harness) hooks() Hooks {
	return Hooks{
		Deliver: func(ctx context.Context, it Item) Outcome {
			h.mu.Lock()
			h.sentAt = append(h.sentAt, time.Now())
			h.mu.Unlock()
			n := h.sent.Add(1)
			if h.deliver != nil {
				return h.deliver(n, it)
			}
			return Outcome{Status: 201, Body: []byte(`{"status":"sent"}`), Wrote: true}
		},
		Paused: func(string) bool { return h.paused.Load() },
		Changed: func(it Item, from string) {
			h.mu.Lock()
			h.changes = append(h.changes, it.ID+":"+from+">"+it.Status)
			h.mu.Unlock()
		},
	}
}

// open opens (or reopens) the outbox from its file, as a new polod would.
func (h *harness) open() {
	h.t.Helper()
	o, err := Open(h.path, h.hooks())
	if err != nil {
		h.t.Fatal(err)
	}
	h.o = o
}

// run runs the delivery loop for a while.
func (h *harness) run(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	h.o.Run(ctx)
}

// runUntil runs the delivery loop until cond holds, and stops it. It fails
// the test if cond does not come to hold.
func (h *harness) runUntil(what string, cond func() bool) {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.o.Run(ctx); close(done) }()
	held := false
	for deadline := time.Now().Add(patience); ; time.Sleep(5 * time.Millisecond) {
		if held = cond(); held || time.Now().After(deadline) {
			break
		}
	}
	cancel()
	<-done
	if !held {
		h.t.Fatalf("after %v: not %s", patience, what)
	}
}

// is returns a condition: the item has this status.
func (h *harness) is(id, status string) func() bool {
	return func() bool {
		it, ok := h.o.Get(id)
		return ok && it.Status == status
	}
}

// due returns the time an item is held until.
func (h *harness) due(it Item) time.Time {
	h.t.Helper()
	when, err := time.Parse(time.RFC3339Nano, it.ReleaseAt)
	if err != nil {
		h.t.Fatalf("release time %q: %v", it.ReleaseAt, err)
	}
	return when
}

// firstSent returns the time of the first delivery attempt.
func (h *harness) firstSent() time.Time {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sentAt) == 0 {
		h.t.Fatal("nothing was sent")
	}
	return h.sentAt[0]
}

// add puts a journalled item into the outbox.
func (h *harness) add(world string, hold time.Duration) Item {
	h.t.Helper()
	it, err := h.o.Add(Item{World: world, Connector: "mail", Action: "send", Request: Request{Scheme: "https", Host: "mail.example.test", Port: 443, Method: "POST", Path: "/v1/messages"}}, hold)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.o.SetEffect(it.ID, "ef-"+it.ID); err != nil {
		h.t.Fatal(err)
	}
	return it
}

func (h *harness) status(id string) string {
	it, ok := h.o.Get(id)
	if !ok {
		h.t.Fatalf("no item %s", id)
	}
	return it.Status
}

func (h *harness) changed() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.changes, " ")
}

func TestHeldUntilItsTimeThenDeliveredOnce(t *testing.T) {
	h := newHarness(t)
	it := h.add("home", 400*time.Millisecond)
	if it.Key == "" || it.Status != Held {
		t.Fatalf("new item: %+v", it)
	}
	h.run(250 * time.Millisecond)
	// Looked at while the hold still lasts, nothing has been sent. (On a
	// machine that stood still for a moment the hold may be over by now;
	// the clock readings below settle it either way.)
	if sent, status := h.sent.Load(), h.status(it.ID); time.Now().Before(h.due(it)) && (sent != 0 || status != Held) {
		t.Fatalf("delivered %d times during the hold, status %s", sent, status)
	}
	h.runUntil("delivered", h.is(it.ID, Delivered))
	if h.sent.Load() != 1 {
		t.Fatalf("after the hold: delivered %d times", h.sent.Load())
	}
	if first := h.firstSent(); first.Before(h.due(it)) {
		t.Fatalf("sent at %v, before its time %v", first, h.due(it))
	}
	h.run(400 * time.Millisecond)
	if h.sent.Load() != 1 {
		t.Fatalf("delivered %d times in the end", h.sent.Load())
	}
	got, _ := h.o.Get(it.ID)
	if got.UpstreamStatus != 201 || string(got.Response) != `{"status":"sent"}` || got.Attempts != 1 || got.Delivered == "" {
		t.Fatalf("delivered item: %+v", got)
	}
	if want := it.ID + ":held>delivering " + it.ID + ":delivering>delivered"; h.changed() != want {
		t.Fatalf("changes %q, want %q", h.changed(), want)
	}
}

func TestNothingLeavesBeforeItIsJournalled(t *testing.T) {
	h := newHarness(t)
	it, err := h.o.Add(Item{World: "home"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	h.run(400 * time.Millisecond)
	if h.sent.Load() != 0 {
		t.Fatal("an item without a journal entry was delivered")
	}
	if _, err := h.o.Release(context.Background(), it.ID); err == nil || h.sent.Load() != 0 {
		t.Fatalf("an item without a journal entry was released: %v", err)
	}
	if err := h.o.SetEffect(it.ID, ""); err == nil {
		t.Fatal("an empty journal entry was accepted")
	}
	if err := h.o.SetEffect(it.ID, "ef-1"); err != nil {
		t.Fatal(err)
	}
	h.runUntil("delivered once journalled", h.is(it.ID, Delivered))
	h.run(200 * time.Millisecond)
	if h.sent.Load() != 1 {
		t.Fatalf("delivered %d times once journalled", h.sent.Load())
	}
}

func TestCancelPreventsDelivery(t *testing.T) {
	h := newHarness(t)
	it := h.add("home", 200*time.Millisecond)
	if _, err := h.o.Cancel(it.ID, "no"); err != nil {
		t.Fatal(err)
	}
	h.run(500 * time.Millisecond)
	if h.sent.Load() != 0 || h.status(it.ID) != Cancelled {
		t.Fatalf("a cancelled item: delivered %d times, status %s", h.sent.Load(), h.status(it.ID))
	}
	if _, err := h.o.Cancel(it.ID, "again"); err == nil {
		t.Fatal("cancelled twice")
	}
	if _, err := h.o.Release(context.Background(), it.ID); err == nil || h.sent.Load() != 0 {
		t.Fatal("a cancelled item was released")
	}
	// It stays cancelled for the next polod too.
	h.open()
	h.run(300 * time.Millisecond)
	if h.sent.Load() != 0 || h.status(it.ID) != Cancelled {
		t.Fatal("a cancelled item came back after a restart")
	}
}

func TestReleaseDeliversOnceHoweverManyAsk(t *testing.T) {
	h := newHarness(t)
	// A delivery that takes a moment, so that the others arrive during it.
	h.deliver = func(int64, Item) Outcome {
		time.Sleep(100 * time.Millisecond)
		return Outcome{Status: 200, Wrote: true}
	}
	it := h.add("home", time.Hour)
	go h.run(600 * time.Millisecond) // the timer is running as well
	var wg sync.WaitGroup
	var ok atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.o.Release(context.Background(), it.ID); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || h.sent.Load() != 1 {
		t.Fatalf("%d of 16 releases succeeded and the item was sent %d times; want 1 and 1", ok.Load(), h.sent.Load())
	}
	if _, err := h.o.Cancel(it.ID, "late"); err == nil {
		t.Fatal("a delivered item was cancelled")
	}
}

func TestStateIsOnDiskBeforeTheRequestLeaves(t *testing.T) {
	h := newHarness(t)
	var onDisk string
	h.deliver = func(_ int64, it Item) Outcome {
		data, err := os.ReadFile(h.path)
		if err != nil {
			t.Error(err)
		}
		var file struct {
			Items []Item `json:"items"`
		}
		json.Unmarshal(data, &file)
		for _, x := range file.Items {
			if x.ID == it.ID {
				onDisk = x.Status
			}
		}
		return Outcome{Status: 200, Wrote: true}
	}
	it := h.add("home", 0)
	h.runUntil("delivered", h.is(it.ID, Delivered))
	if onDisk != Delivering {
		t.Fatalf("while the request was being sent the file said %q, want %q", onDisk, Delivering)
	}
}

func TestInterruptedDeliveryIsNotRepeated(t *testing.T) {
	h := newHarness(t)
	it := h.add("home", time.Hour)
	// Put the file into the state a polod leaves when it dies between
	// sending the request and storing the answer.
	data, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"status": "held"`) {
		t.Fatalf("unexpected file: %s", data)
	}
	if err := os.WriteFile(h.path, []byte(strings.Replace(string(data), `"status": "held"`, `"status": "delivering"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	h.open()
	if h.status(it.ID) != Uncertain {
		t.Fatalf("after a restart the interrupted item is %s, want uncertain", h.status(it.ID))
	}
	if want := it.ID + ":delivering>uncertain"; h.changed() != want {
		t.Fatalf("changes %q, want %q", h.changed(), want)
	}
	h.run(400 * time.Millisecond)
	if _, err := h.o.Release(context.Background(), it.ID); err == nil {
		t.Fatal("an uncertain item was released")
	}
	if _, err := h.o.Cancel(it.ID, "x"); err == nil {
		t.Fatal("an uncertain item was cancelled as if it had not been sent")
	}
	// And it stays that way.
	h.open()
	h.run(300 * time.Millisecond)
	if h.sent.Load() != 0 || h.status(it.ID) != Uncertain {
		t.Fatalf("an interrupted delivery was sent again (%d) or changed (%s)", h.sent.Load(), h.status(it.ID))
	}
}

func TestHeldItemsSurviveARestart(t *testing.T) {
	// The first polod stops while the item is still held. How long the
	// hold has to be for that depends on the machine: if the first polod
	// was still running when the hold ended, the attempt shows nothing
	// about restarts and is made again with a longer hold.
	var h *harness
	var soon, later Item
	for hold := time.Second; ; hold *= 2 {
		h = newHarness(t)
		soon = h.add("home", hold)
		later = h.add("home", time.Hour)
		h.run(100 * time.Millisecond)
		if stopped := time.Now(); stopped.Before(h.due(soon)) {
			break
		}
		if hold > patience {
			t.Fatalf("the first run, of a tenth of a second, took longer than a hold of %v", hold)
		}
	}
	if h.sent.Load() != 0 || h.status(soon.ID) != Held {
		t.Fatalf("sent %d times before its time, status %s", h.sent.Load(), h.status(soon.ID))
	}
	// A new polod, some time after the first hold is over. Nothing ran in
	// between.
	time.Sleep(time.Until(h.due(soon)) + 100*time.Millisecond)
	h.open()
	if h.sent.Load() != 0 {
		t.Fatal("sent while nothing was running")
	}
	got, _ := h.o.Get(soon.ID)
	if got.Status != Held || got.ReleaseAt != soon.ReleaseAt || got.Key != soon.Key {
		t.Fatalf("after a restart: %+v, was %+v", got, soon)
	}
	h.runUntil("delivered after a restart", h.is(soon.ID, Delivered))
	if h.sent.Load() != 1 || h.status(later.ID) != Held {
		t.Fatalf("after a restart: sent %d, the later item is %s", h.sent.Load(), h.status(later.ID))
	}
	h.open()
	h.run(300 * time.Millisecond)
	if h.sent.Load() != 1 {
		t.Fatalf("delivered again after another restart: %d", h.sent.Load())
	}
}

func TestAnAttemptThatSentNothingIsRepeated(t *testing.T) {
	old := retryStep
	retryStep = 30 * time.Millisecond
	defer func() { retryStep = old }()
	h := newHarness(t)
	h.deliver = func(n int64, _ Item) Outcome {
		if n < 3 {
			return Outcome{Err: errors.New("connection refused")} // Wrote is false
		}
		return Outcome{Status: 201, Wrote: true}
	}
	it := h.add("home", 0)
	h.runUntil("delivered at the third attempt", h.is(it.ID, Delivered))
	h.run(200 * time.Millisecond)
	got, _ := h.o.Get(it.ID)
	if got.Status != Delivered || got.Attempts != 3 || h.sent.Load() != 3 {
		t.Fatalf("after two attempts that sent nothing: %+v, %d attempts made", got, h.sent.Load())
	}
}

func TestGivingUpWhenNothingCanBeSent(t *testing.T) {
	old := retryStep
	retryStep = 10 * time.Millisecond
	defer func() { retryStep = old }()
	h := newHarness(t)
	h.deliver = func(int64, Item) Outcome { return Outcome{Err: errors.New("no route")} }
	it := h.add("home", 0)
	h.runUntil("given up", h.is(it.ID, Failed))
	got, _ := h.o.Get(it.ID)
	if got.Status != Failed || got.Attempts != maxAttempts || h.sent.Load() != maxAttempts {
		t.Fatalf("after %d attempts: %+v", h.sent.Load(), got)
	}
	if !strings.HasSuffix(h.changed(), ":delivering>failed") {
		t.Fatalf("changes %q", h.changed())
	}
	h.run(300 * time.Millisecond)
	if h.sent.Load() != maxAttempts {
		t.Fatal("a failed item was tried again")
	}
}

func TestSentWithoutAnAnswerIsUncertainAndNotRepeated(t *testing.T) {
	h := newHarness(t)
	h.deliver = func(int64, Item) Outcome {
		return Outcome{Err: errors.New("connection reset"), Wrote: true}
	}
	it := h.add("home", 0)
	h.runUntil("uncertain", h.is(it.ID, Uncertain))
	h.run(200 * time.Millisecond)
	if h.sent.Load() != 1 || h.status(it.ID) != Uncertain {
		t.Fatalf("sent %d times, status %s; want 1 and uncertain", h.sent.Load(), h.status(it.ID))
	}
	h.open()
	h.run(300 * time.Millisecond)
	if h.sent.Load() != 1 {
		t.Fatal("an uncertain item was sent again")
	}
}

func TestAFailedReleaseLeavesTheItemHeld(t *testing.T) {
	h := newHarness(t)
	fail := true
	h.deliver = func(int64, Item) Outcome {
		if fail {
			return Outcome{Err: errors.New("connection refused")}
		}
		return Outcome{Status: 200, Wrote: true}
	}
	it := h.add("home", time.Hour)
	if _, err := h.o.Release(context.Background(), it.ID); err == nil {
		t.Fatal("a release that sent nothing reported success")
	}
	got, _ := h.o.Get(it.ID)
	if got.Status != Held || got.ReleaseAt != it.ReleaseAt || got.Note == "" {
		t.Fatalf("after a release that sent nothing: %+v", got)
	}
	fail = false
	if _, err := h.o.Release(context.Background(), it.ID); err != nil {
		t.Fatal(err)
	}
	if h.status(it.ID) != Delivered || h.sent.Load() != 2 {
		t.Fatalf("status %s after %d attempts", h.status(it.ID), h.sent.Load())
	}
}

func TestAPausedWorldSendsNothing(t *testing.T) {
	h := newHarness(t)
	h.paused.Store(true)
	it := h.add("home", 0)
	h.run(400 * time.Millisecond)
	if h.sent.Load() != 0 || h.status(it.ID) != Held {
		t.Fatal("an item of a paused world was delivered")
	}
	if _, err := h.o.Release(context.Background(), it.ID); err == nil || h.sent.Load() != 0 {
		t.Fatalf("an item of a paused world was released: %v", err)
	}
	h.paused.Store(false)
	h.runUntil("delivered once the world was resumed", h.is(it.ID, Delivered))
	if h.sent.Load() != 1 {
		t.Fatalf("sent %d times once the world was resumed", h.sent.Load())
	}
}

func TestADeliveryUnderWayIsFinishedWhenStopping(t *testing.T) {
	h := newHarness(t)
	var sawCancel atomic.Bool
	began := make(chan struct{})
	h.o.hooks.Deliver = func(ctx context.Context, _ Item) Outcome {
		close(began)
		select {
		case <-ctx.Done():
			sawCancel.Store(true)
			return Outcome{Err: ctx.Err(), Wrote: true}
		case <-time.After(300 * time.Millisecond):
			return Outcome{Status: 200, Wrote: true}
		}
	}
	it := h.add("home", 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.o.Run(ctx); close(done) }()
	<-began
	cancel() // polod is asked to stop while the request is out
	<-done
	if sawCancel.Load() || h.status(it.ID) != Delivered {
		t.Fatalf("the delivery was cut short by the stop (status %s)", h.status(it.ID))
	}
}

func TestCancelWorldAndOrphans(t *testing.T) {
	h := newHarness(t)
	a := h.add("home", time.Hour)
	b := h.add("other", time.Hour)
	orphan, err := h.o.Add(Item{World: "home"}, time.Hour) // never journalled
	if err != nil {
		t.Fatal(err)
	}
	h.o.CancelWorld("home", "its world was discarded")
	if h.status(a.ID) != Cancelled || h.status(b.ID) != Held {
		t.Fatalf("after cancelling a world: %s, %s", h.status(a.ID), h.status(b.ID))
	}
	// CancelWorld also takes the item that was never journalled; make
	// another one and let a restart find it.
	if h.status(orphan.ID) != Cancelled {
		t.Fatalf("orphan: %s", h.status(orphan.ID))
	}
	orphan2, err := h.o.Add(Item{World: "other"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	h.open()
	if h.status(orphan2.ID) != Cancelled || h.status(b.ID) != Held {
		t.Fatalf("after a restart the item that was never journalled is %s", h.status(orphan2.ID))
	}
	h.run(300 * time.Millisecond)
	if h.sent.Load() != 0 {
		t.Fatal("something was delivered")
	}
	if list := h.o.List("", false); len(list) != 1 || list[0].ID != b.ID {
		t.Fatalf("held items: %+v", list)
	}
	if list := h.o.List("home", true); len(list) != 2 {
		t.Fatalf("all items of home: %+v", list)
	}
}

func TestFileIsPrivate(t *testing.T) {
	h := newHarness(t)
	h.add("home", time.Hour)
	st, err := os.Stat(h.path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("the outbox file has mode %o, want 600", st.Mode().Perm())
	}
}
