package grants

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixture struct {
	*Store
	clock time.Time
	tasks map[string]string
	types []string
}

func newStore(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{clock: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC), tasks: map[string]string{"home": "", "helper": "fork-helper", "other": ""}}
	var mu sync.Mutex
	seq := int64(0)
	s, err := Open(filepath.Join(t.TempDir(), "grants.json"),
		func(typ, world string, payload map[string]any) (int64, error) {
			mu.Lock()
			defer mu.Unlock()
			seq++
			f.types = append(f.types, typ)
			return seq, nil
		},
		func(world string) (string, bool) {
			task, ok := f.tasks[world]
			return task, ok
		})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return f.clock }
	f.Store = s
	return f
}

var base = Request{World: "home", Scheme: "https", Host: "api.example.test", Port: 443, Method: "POST", Path: "/v1/send", Query: "a=1", Purpose: "report", BodySHA256: "abc"}

func (f *fixture) grant(t *testing.T, r Request, scope string, until time.Time, pattern string) Grant {
	t.Helper()
	id, err := f.Ask(Approval{Request: r})
	if err != nil {
		t.Fatal(err)
	}
	g, err := f.Approve(id, scope, until, pattern)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestOnceIsExactlyOnceAndExactlyThatRequest(t *testing.T) {
	f := newStore(t)
	g := f.grant(t, base, Once, time.Time{}, "")

	for name, change := range map[string]func(*Request){
		"world":   func(r *Request) { r.World = "other" },
		"scheme":  func(r *Request) { r.Scheme = "http" },
		"host":    func(r *Request) { r.Host = "api2.example.test" },
		"port":    func(r *Request) { r.Port = 8443 },
		"method":  func(r *Request) { r.Method = "PUT" },
		"path":    func(r *Request) { r.Path = "/v1/send/2" },
		"query":   func(r *Request) { r.Query = "a=2" },
		"purpose": func(r *Request) { r.Purpose = "other" },
		"body":    func(r *Request) { r.BodySHA256 = "def" },
	} {
		r := base
		change(&r)
		if id, ok := f.Use(r); ok {
			t.Fatalf("a request with a different %s used grant %s", name, id)
		}
	}
	// Many at once: exactly one wins.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := f.Use(base); ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d of 50 concurrent requests used a once-grant, want exactly 1", wins)
	}
	if v := f.Grants("home", true); len(v) != 1 || v[0].Valid || v[0].WhyInvalid != "used" || v[0].ID != g.ID {
		t.Fatalf("after use: %+v", v)
	}
}

func TestScopes(t *testing.T) {
	f := newStore(t)

	// until
	g := f.grant(t, base, Until, f.clock.Add(time.Hour), "")
	other := base
	other.Query, other.BodySHA256 = "zzz", "zzz" // only a once-grant is tied to query and body
	if _, ok := f.Use(other); !ok {
		t.Fatal("a timed grant did not cover a request with another body")
	}
	f.clock = f.clock.Add(59 * time.Minute)
	if _, ok := f.Use(base); !ok {
		t.Fatal("a timed grant stopped before its time")
	}
	f.clock = f.clock.Add(time.Minute)
	if _, ok := f.Use(base); ok {
		t.Fatal("a timed grant worked at its expiry time")
	}
	if v := f.Grants("", true); v[0].ID != g.ID || v[0].WhyInvalid != "expired" {
		t.Fatalf("expired grant: %+v", v[0])
	}

	// task
	r2 := base
	r2.Path = "/v1/task"
	if id, _ := f.Ask(Approval{Request: r2}); true {
		if _, err := f.Approve(id, Task, time.Time{}, ""); err == nil {
			t.Fatal("a task grant was given to a world without a task")
		}
	}
	f.tasks["home"] = "t1"
	g2 := f.grant(t, r2, Task, time.Time{}, "")
	if _, ok := f.Use(r2); !ok {
		t.Fatal("a task grant did not work during its task")
	}
	f.tasks["home"] = "t2"
	if _, ok := f.Use(r2); ok {
		t.Fatal("a task grant worked in another task")
	}
	f.tasks["home"] = "t1"
	if _, ok := f.Use(r2); !ok {
		t.Fatal("a task grant did not work when its task is current")
	}

	// standing with a pattern, and revoke
	r3 := base
	r3.Path = "/v1/files/a"
	g3 := f.grant(t, r3, Standing, time.Time{}, "/v1/files/*")
	r3.Path = "/v1/files/b"
	if _, ok := f.Use(r3); !ok {
		t.Fatal("a pattern grant did not cover a matching path")
	}
	r3.Path = "/v1/files/b/c"
	if _, ok := f.Use(r3); ok {
		t.Fatal("a pattern grant covered a deeper path")
	}
	if err := f.Revoke(g3.ID, ""); err != nil {
		t.Fatal(err)
	}
	r3.Path = "/v1/files/b"
	if _, ok := f.Use(r3); ok {
		t.Fatal("a revoked grant worked")
	}
	if err := f.Revoke(g3.ID, ""); err == nil {
		t.Fatal("revoking twice succeeded")
	}

	// A gone world ends its grants.
	delete(f.tasks, "home")
	if _, ok := f.Use(r2); ok {
		t.Fatal("a grant of a discarded world worked")
	}
	_ = g2

	// Bad approvals.
	f.tasks["home"] = ""
	id, _ := f.Ask(Approval{Request: base})
	for name, try := range map[string]func() error{
		"unknown scope":             func() error { _, err := f.Approve(id, "forever", time.Time{}, ""); return err },
		"until without a time":      func() error { _, err := f.Approve(id, Until, time.Time{}, ""); return err },
		"until in the past":         func() error { _, err := f.Approve(id, Until, f.clock.Add(-time.Second), ""); return err },
		"once with a pattern":       func() error { _, err := f.Approve(id, Once, time.Time{}, "/v1/**"); return err },
		"pattern not covering path": func() error { _, err := f.Approve(id, Standing, time.Time{}, "/v2/**"); return err },
		"bad pattern":               func() error { _, err := f.Approve(id, Standing, time.Time{}, "v1"); return err },
		"unknown approval":          func() error { _, err := f.Approve("ap-999", Once, time.Time{}, ""); return err },
	} {
		if try() == nil {
			t.Errorf("approve with %s succeeded", name)
		}
	}
	if err := f.Deny(id, "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Approve(id, Once, time.Time{}, ""); err == nil {
		t.Fatal("a denied approval was approved")
	}
}

func TestDelegationNeverWidens(t *testing.T) {
	f := newStore(t)
	limit := f.clock.Add(time.Hour)
	parents := map[string]Grant{}
	for i, scope := range []string{Once, Task, Until, Standing} {
		r := base
		r.Path = "/v1/" + scope
		f.tasks["home"] = "t1"
		until := time.Time{}
		if scope == Until {
			until = limit
		}
		parents[scope] = f.grant(t, r, scope, until, "")
		_ = i
	}
	allowed := map[string][]string{
		Once:     {Once},
		Task:     {Once, Task},
		Until:    {Once, Task, Until},
		Standing: {Once, Task, Until, Standing},
	}
	for parentScope, parent := range parents {
		for _, childScope := range []string{Once, Task, Until, Standing} {
			want := false
			for _, a := range allowed[parentScope] {
				want = want || a == childScope
			}
			until := time.Time{}
			if childScope == Until {
				until = limit.Add(-time.Minute)
			}
			_, err := f.Delegate("home", parent.ID, "helper", childScope, until)
			if (err == nil) != want {
				t.Errorf("delegating a %s grant as %s: err=%v, want allowed=%v", parentScope, childScope, err, want)
			}
		}
	}
	// Expiry: not later than the parent's, and required.
	p := parents[Until]
	if _, err := f.Delegate("home", p.ID, "helper", Until, limit.Add(time.Second)); err == nil {
		t.Error("a delegation with a later expiry was accepted")
	}
	if _, err := f.Delegate("home", p.ID, "helper", Until, time.Time{}); err == nil {
		t.Error("a timed delegation without a time was accepted")
	}
	if _, err := f.Delegate("home", p.ID, "helper", Until, limit); err != nil {
		t.Errorf("a delegation with the same expiry was refused: %v", err)
	}
	// Only the holder delegates.
	if _, err := f.Delegate("other", p.ID, "helper", Once, time.Time{}); err == nil || !strings.Contains(err.Error(), "has no grant") {
		t.Errorf("a world delegated a grant it does not hold: %v", err)
	}
	if _, err := f.Delegate("home", "gr-999", "helper", Once, time.Time{}); err == nil {
		t.Error("an unknown grant was delegated")
	}

	// A chain: the grandchild cannot outlive or outrank anyone above it,
	// and revoking the top ends the whole chain.
	child, err := f.Delegate("home", parents[Standing].ID, "helper", Until, limit)
	if err != nil {
		t.Fatal(err)
	}
	f.tasks["deeper"] = "fork-deeper"
	if _, err := f.Delegate("helper", child.ID, "deeper", Standing, time.Time{}); err == nil {
		t.Error("a timed grant was delegated onward as standing")
	}
	if _, err := f.Delegate("helper", child.ID, "deeper", Until, limit.Add(time.Minute)); err == nil {
		t.Error("a grandchild got a later expiry than its parent")
	}
	grandchild, err := f.Delegate("helper", child.ID, "deeper", Until, limit.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	r := base
	r.Path, r.World = "/v1/"+Standing, "deeper"
	if _, ok := f.Use(r); !ok {
		t.Fatal("the grandchild grant does not work")
	}
	if err := f.Revoke(parents[Standing].ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Use(r); ok {
		t.Fatal("the grandchild grant works after the top of its chain was revoked")
	}
	for _, v := range f.Grants("", true) {
		if (v.ID == child.ID || v.ID == grandchild.ID) && (v.Valid || !v.Revoked) {
			t.Errorf("grant %s after its ancestor was revoked: %+v", v.ID, v)
		}
	}
}

func TestStorePersistsAndLimitsPending(t *testing.T) {
	f := newStore(t)
	g := f.grant(t, base, Standing, time.Time{}, "")
	reopened, err := Open(f.path, f.record, f.task)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.Use(base); !ok {
		t.Fatal("a grant did not survive reopening the store")
	}
	if v := reopened.Grants("", true); len(v) != 1 || v[0].ID != g.ID {
		t.Fatalf("grants after reopening: %+v", v)
	}

	// The same request asks once; a flood is cut off.
	r := base
	r.Path = "/v1/flood"
	first, _ := f.Ask(Approval{Request: r})
	if second, _ := f.Ask(Approval{Request: r}); second != first {
		t.Fatal("an identical request filed a second approval")
	}
	var lastErr error
	for i := 0; i < MaxPending+5; i++ {
		r.Query = strings.Repeat("x", i+1)
		_, lastErr = f.Ask(Approval{Request: r})
	}
	if lastErr != ErrQueueFull {
		t.Fatalf("flooding approvals: %v, want ErrQueueFull", lastErr)
	}
	if n := len(f.Approvals("home", false)); n != MaxPending {
		t.Fatalf("%d approvals pending, want %d", n, MaxPending)
	}
	// Another world is not affected.
	o := base
	o.World = "other"
	if _, err := f.Ask(Approval{Request: o}); err != nil {
		t.Fatalf("another world could not ask: %v", err)
	}
	// Ending a world's business cancels what is pending and revokes its grants.
	if err := f.ForgetWorld("home"); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Approvals("home", false)); n != 0 {
		t.Fatalf("%d approvals pending after the world was forgotten", n)
	}
	if _, ok := f.Use(base); ok {
		t.Fatal("a grant of a forgotten world worked")
	}
}
