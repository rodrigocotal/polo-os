// Package outbox holds actions that cannot be undone until their hold period
// is over.
//
// A final action that has been allowed is not carried out at once. It waits
// here, where the owner can cancel it or release it early. When its time
// comes it is delivered exactly once:
//
//   - An item is marked "delivering" on disk before the request is sent and
//     "delivered" after. Only an item that is "held" is ever picked up, so
//     two triggers (the timer and the owner, or two owners) cannot both send
//     it.
//   - A polod that restarts during the hold finds the item still "held",
//     with its release time, and carries on.
//   - A polod that died while an item was "delivering" does not know whether
//     the request arrived. It does not send it again: the item becomes
//     "uncertain" and the owner is told. The same happens when a request
//     went out and no answer came back. Every delivery carries an
//     Idempotency-Key, so that a service that honours it could be retried
//     safely by the owner.
//   - An attempt that failed before there was a connection to the service
//     changed nothing outside. The item stays "held" and is tried again.
//
// So an item is delivered at most once, and the owner is told whenever it is
// not known that it was delivered exactly once.
package outbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Statuses of an item.
const (
	Held       = "held"
	Delivering = "delivering"
	Delivered  = "delivered"
	Cancelled  = "cancelled"
	Failed     = "failed"
	Uncertain  = "uncertain"
)

// Request is the request an item will send, as it was decided: with the
// world's surrogate in place of any credential.
type Request struct {
	Scheme  string              `json:"scheme"`
	Host    string              `json:"host"`
	Port    int                 `json:"port"`
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	Header  map[string][]string `json:"header,omitempty"`
	Body    []byte              `json:"body,omitempty"`
	Private bool                `json:"private,omitempty"`
}

// Item is one held action.
type Item struct {
	ID        string  `json:"id"`
	World     string  `json:"world"`
	Connector string  `json:"connector"`
	Action    string  `json:"action"`
	EffectID  string  `json:"effect_id"`
	Status    string  `json:"status"`
	Created   string  `json:"created"`
	ReleaseAt string  `json:"release_at"`
	Request   Request `json:"request"`
	// Key is sent as Idempotency-Key with the delivery.
	Key      string `json:"key"`
	Attempts int    `json:"attempts"`
	// Set once delivered.
	Delivered      string `json:"delivered,omitempty"`
	UpstreamStatus int    `json:"upstream_status,omitempty"`
	Response       []byte `json:"response,omitempty"`
	Note           string `json:"note,omitempty"`
}

// Outcome is what one delivery attempt produced.
type Outcome struct {
	Status int    // the service's HTTP status
	Body   []byte // the start of its response
	// Wrote reports whether the request may have reached the service. If
	// it is false, nothing happened outside and the attempt can be
	// repeated.
	Wrote bool
	Err   error
}

// Hooks connect the outbox to the rest of polod.
type Hooks struct {
	// Deliver sends an item's request.
	Deliver func(ctx context.Context, item Item) Outcome
	// Paused reports whether a world's egress is paused. Held items of a
	// paused world wait.
	Paused func(world string) bool
	// Changed is called after an item's status has changed.
	Changed func(item Item, from string)
}

// Outbox is the open outbox.
type Outbox struct {
	mu    sync.Mutex
	path  string
	hooks Hooks
	Next  int     `json:"next"`
	Items []*Item `json:"items"`
	wake  chan struct{}
}

const (
	maxResponse = 64 << 10
	maxAttempts = 5
)

// retryStep is how long an item waits after its first failed attempt; each
// further attempt waits one step longer.
var retryStep = 5 * time.Second

// Open loads the outbox at path. Items that were being delivered when polod
// last stopped become uncertain. Items that were added but never journalled,
// because polod stopped in between, are cancelled: the caller was never told
// that they were accepted.
func Open(path string, hooks Hooks) (*Outbox, error) {
	o := &Outbox{path: path, hooks: hooks, wake: make(chan struct{}, 1)}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return o, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(data, o); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	type change struct {
		item Item
		from string
	}
	var changed []change
	for _, it := range o.Items {
		switch {
		case it.Status == Delivering:
			it.Status = Uncertain
			it.Note = "polod stopped while this was being delivered; it is not known whether the service received it"
			changed = append(changed, change{*it, Delivering})
		case it.Status == Held && it.EffectID == "":
			it.Status = Cancelled
			it.Note = "polod stopped before this action was journalled; it was never accepted"
			changed = append(changed, change{*it, Held})
		}
	}
	if len(changed) > 0 {
		if err := o.save(); err != nil {
			return nil, err
		}
		for _, c := range changed {
			o.notify(c.item, c.from)
		}
	}
	return o, nil
}

func (o *Outbox) save() error {
	data, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	tmp := o.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	// The state must be on disk before a request leaves.
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, o.path)
}

func (o *Outbox) notify(it Item, from string) {
	if o.hooks.Changed != nil {
		o.hooks.Changed(it, from)
	}
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// Add puts an action into the outbox, to be released after hold. The item is
// not delivered before SetEffect has tied it to its journal entry.
func (o *Outbox) Add(it Item, hold time.Duration) (Item, error) {
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return Item{}, err
	}
	o.mu.Lock()
	o.Next++
	it.ID = fmt.Sprintf("ob-%d", o.Next)
	it.Status = Held
	now := time.Now()
	it.Created, it.ReleaseAt = stamp(now), stamp(now.Add(hold))
	it.Key = hex.EncodeToString(key)
	it.EffectID = ""
	o.Items = append(o.Items, &it)
	err := o.save()
	if err != nil {
		o.Items = o.Items[:len(o.Items)-1]
	}
	o.mu.Unlock()
	if err != nil {
		return Item{}, err
	}
	return it, nil
}

// SetEffect ties an item to its journal entry. From then on the item can be
// delivered.
func (o *Outbox) SetEffect(id, effectID string) error {
	if effectID == "" {
		return errors.New("an outbox item needs a journal entry")
	}
	o.mu.Lock()
	it := o.find(id)
	if it == nil {
		o.mu.Unlock()
		return fmt.Errorf("no outbox item %s", id)
	}
	it.EffectID = effectID
	err := o.save()
	o.mu.Unlock()
	if err == nil {
		o.poke()
	}
	return err
}

func (o *Outbox) find(id string) *Item {
	for _, it := range o.Items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

// Get returns one item.
func (o *Outbox) Get(id string) (Item, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if it := o.find(id); it != nil {
		return *it, true
	}
	return Item{}, false
}

// List returns items: of one world or of all; only held ones unless all.
func (o *Outbox) List(world string, all bool) []Item {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := []Item{}
	for _, it := range o.Items {
		if (world == "" || it.World == world) && (all || it.Status == Held) {
			out = append(out, *it)
		}
	}
	return out
}

// Cancel takes a held item out. It will not be delivered.
func (o *Outbox) Cancel(id, note string) (Item, error) {
	o.mu.Lock()
	it := o.find(id)
	if it == nil {
		o.mu.Unlock()
		return Item{}, fmt.Errorf("no outbox item %s", id)
	}
	if it.Status != Held {
		status := it.Status
		o.mu.Unlock()
		return Item{}, fmt.Errorf("outbox item %s is %s, not held; it cannot be cancelled", id, status)
	}
	it.Status, it.Note = Cancelled, note
	snapshot := *it
	err := o.save()
	o.mu.Unlock()
	if err != nil {
		return Item{}, err
	}
	o.notify(snapshot, Held)
	return snapshot, nil
}

// CancelWorld cancels every held item of a world.
func (o *Outbox) CancelWorld(world, note string) {
	for _, it := range o.List(world, false) {
		o.Cancel(it.ID, note)
	}
}

// Release delivers a held item now, on the owner's word, whatever its
// release time. A world whose egress is paused sends nothing, not even this:
// the owner resumes it first.
func (o *Outbox) Release(ctx context.Context, id string) (Item, error) {
	o.mu.Lock()
	it := o.find(id)
	if it == nil {
		o.mu.Unlock()
		return Item{}, fmt.Errorf("no outbox item %s", id)
	}
	status, world, armed := it.Status, it.World, it.EffectID != ""
	o.mu.Unlock()
	if status != Held || !armed {
		return Item{}, fmt.Errorf("outbox item %s is %s, not held; it cannot be released", id, status)
	}
	if o.hooks.Paused != nil && o.hooks.Paused(world) {
		return Item{}, fmt.Errorf("the egress of world %s is paused; resume the world first, or cancel the item", world)
	}
	return o.deliver(ctx, id, true)
}

// deliver sends one item. It is the only place a request leaves the outbox.
func (o *Outbox) deliver(ctx context.Context, id string, forced bool) (Item, error) {
	// A delivery that has begun is not abandoned because whoever started it
	// went away, or because polod was asked to stop: that would leave it
	// uncertain for no reason. Deliver sets its own time limit.
	ctx = context.WithoutCancel(ctx)
	o.mu.Lock()
	it := o.find(id)
	if it == nil || it.Status != Held || it.EffectID == "" {
		// Someone else got there first, or it was cancelled.
		status := "gone"
		if it != nil {
			status = it.Status
		}
		o.mu.Unlock()
		return Item{}, fmt.Errorf("outbox item %s is %s, not held", id, status)
	}
	it.Status = Delivering
	it.Attempts++
	// On disk before the request leaves: if polod dies now, the next polod
	// will not send it a second time.
	if err := o.save(); err != nil {
		it.Status = Held
		it.Attempts--
		o.mu.Unlock()
		return Item{}, err
	}
	snapshot := *it
	o.mu.Unlock()
	o.notify(snapshot, Held)

	out := o.hooks.Deliver(ctx, snapshot)

	o.mu.Lock()
	it = o.find(id)
	switch {
	case out.Err == nil:
		it.Status, it.Delivered, it.UpstreamStatus = Delivered, stamp(time.Now()), out.Status
		if len(out.Body) > maxResponse {
			out.Body = out.Body[:maxResponse]
		}
		it.Response = out.Body
	case !out.Wrote && (forced || it.Attempts < maxAttempts):
		// Nothing was sent. The item is held again and tried later.
		it.Status = Held
		retry := time.Now().Add(time.Duration(it.Attempts) * retryStep)
		if release, err := time.Parse(time.RFC3339Nano, it.ReleaseAt); err != nil || release.Before(retry) {
			it.ReleaseAt = stamp(retry)
		}
		it.Note = "a delivery attempt failed before anything was sent: " + out.Err.Error()
	case !out.Wrote:
		it.Status = Failed
		it.Note = fmt.Sprintf("not delivered after %d attempts; nothing was sent: %s", it.Attempts, out.Err.Error())
	default:
		it.Status = Uncertain
		it.Note = "the request may have reached the service, but no answer came back: " + out.Err.Error()
	}
	snapshot = *it
	err := o.save()
	o.mu.Unlock()
	o.notify(snapshot, Delivering)
	if err != nil {
		return snapshot, err
	}
	if out.Err != nil {
		return snapshot, fmt.Errorf("delivery of %s: %w", id, out.Err)
	}
	return snapshot, nil
}

func (o *Outbox) poke() {
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

// due returns the ids of held items whose time has come.
func (o *Outbox) due() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	var ids []string
	for _, it := range o.Items {
		if it.Status != Held || it.EffectID == "" {
			continue
		}
		release, err := time.Parse(time.RFC3339Nano, it.ReleaseAt)
		if err != nil || !now.Before(release) {
			if o.hooks.Paused != nil && o.hooks.Paused(it.World) {
				continue
			}
			ids = append(ids, it.ID)
		}
	}
	return ids
}

// Run delivers items as their hold periods end, one at a time, until ctx is
// cancelled. A delivery that is under way when that happens is finished
// before Run returns.
func (o *Outbox) Run(ctx context.Context) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-o.wake:
		}
		for _, id := range o.due() {
			if ctx.Err() != nil {
				return
			}
			o.deliver(ctx, id, false)
		}
	}
}
