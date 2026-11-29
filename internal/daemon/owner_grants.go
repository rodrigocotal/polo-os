package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"polo/internal/gate"
	"polo/internal/grants"
)

// approver connects the gatekeeper to the store of approvals and grants.
type approver struct{ d *Daemon }

// grantRequest is the part of a request that grants are matched against.
func grantRequest(req *gate.Request) grants.Request {
	sum := sha256.Sum256(req.Body)
	return grants.Request{
		World: req.World, Scheme: req.Scheme, Host: req.Host, Port: req.Port, Method: req.Method,
		Path: req.Path, Query: req.Query, Purpose: req.Purpose, BodySHA256: hex.EncodeToString(sum[:]),
	}
}

func (a approver) Use(req *gate.Request) (string, bool) {
	return a.d.grants.Use(grantRequest(req))
}

// Ask files a request for the owner, with everything the owner needs to
// judge it: the target, the purpose the agent states, the headers and the
// start of the body. Surrogate tokens are masked; real secrets are not in a
// world's request in the first place.
func (a approver) Ask(req *gate.Request, v gate.Verdict, labels []string) (string, error) {
	headers := map[string][]string{}
	size := 0
	for name, values := range req.Header {
		if name == gate.PurposeHeader {
			continue
		}
		for _, value := range values {
			if size += len(name) + len(value); size > 16<<10 {
				break
			}
			headers[name] = append(headers[name], maskTokens(value))
		}
	}
	preview := req.Body
	if len(preview) > 2048 {
		preview = preview[:2048]
	}
	return a.d.grants.Ask(grants.Approval{
		Request:     grantRequest(req),
		URL:         maskTokens(req.URL()),
		Reason:      v.Detail,
		Rule:        v.Rule,
		Labels:      labels,
		Headers:     headers,
		BodyBytes:   len(req.Body),
		BodyPreview: maskTokens(strings.ToValidUTF8(string(preview), "�")),
		Via:         req.Via,
		Connector:   req.Connector,
		Action:      req.Action,
	})
}

func (d *Daemon) grantRoutes() {
	d.mux.HandleFunc("GET /v1/approvals", handler(d.ownerApprovals))
	d.mux.HandleFunc("GET /v1/approvals/{id}", handler(d.ownerApproval))
	d.mux.HandleFunc("POST /v1/approvals/{id}/approve", handler(d.ownerApprove))
	d.mux.HandleFunc("POST /v1/approvals/{id}/deny", handler(d.ownerDeny))
	d.mux.HandleFunc("GET /v1/grants", handler(d.ownerGrants))
	d.mux.HandleFunc("POST /v1/grants/{id}/revoke", handler(d.ownerRevoke))
	d.mux.HandleFunc("POST /v1/worlds/{name}/task", handler(d.ownerWorldTask))
}

func (d *Daemon) ownerApprovals(r *http.Request) (any, error) {
	return map[string]any{"approvals": d.grants.Approvals(r.URL.Query().Get("world"), r.URL.Query().Get("all") != "")}, nil
}

func (d *Daemon) ownerApproval(r *http.Request) (any, error) {
	a, ok := d.grants.Approval(r.PathValue("id"))
	if !ok {
		return nil, errNotFound("no approval %s", r.PathValue("id"))
	}
	return a, nil
}

// ownerApprove is the owner's "yes". It exists on the owner socket only.
func (d *Daemon) ownerApprove(r *http.Request) (any, error) {
	var in struct {
		Scope string `json:"scope"`
		Until string `json:"until"`
		Path  string `json:"path"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if in.Scope == "" {
		in.Scope = grants.Once
	}
	var until time.Time
	if in.Until != "" {
		var err error
		if until, err = time.Parse(time.RFC3339, in.Until); err != nil {
			return nil, errBadRequest("until must be an RFC 3339 time")
		}
	}
	g, err := d.grants.Approve(r.PathValue("id"), in.Scope, until, in.Path)
	if err != nil {
		return nil, errStatus(http.StatusUnprocessableEntity, "%v", err)
	}
	return map[string]any{"approval": r.PathValue("id"), "grant_id": g.ID, "grant": g}, nil
}

func (d *Daemon) ownerDeny(r *http.Request) (any, error) {
	var in struct {
		Note string `json:"note"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if err := d.grants.Deny(r.PathValue("id"), in.Note); err != nil {
		return nil, errStatus(http.StatusUnprocessableEntity, "%v", err)
	}
	return nil, nil
}

func (d *Daemon) ownerGrants(r *http.Request) (any, error) {
	return map[string]any{"grants": d.grants.Grants(r.URL.Query().Get("world"), r.URL.Query().Get("all") != "")}, nil
}

func (d *Daemon) ownerRevoke(r *http.Request) (any, error) {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if err := d.grants.Revoke(r.PathValue("id"), in.Reason); err != nil {
		return nil, errStatus(http.StatusUnprocessableEntity, "%v", err)
	}
	return nil, nil
}

// ownerWorldTask starts a task in a world or ends the current one.
func (d *Daemon) ownerWorldTask(r *http.Request) (any, error) {
	if err := d.needWorlds(); err != nil {
		return nil, err
	}
	var in struct {
		Task string `json:"task"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if err := d.worlds.SetTask(r.PathValue("name"), in.Task); err != nil {
		return nil, worldErr(err)
	}
	return map[string]any{"world": r.PathValue("name"), "task": in.Task}, nil
}

// worldTask tells the grants store about a world's task.
func (d *Daemon) worldTask(name string) (string, bool) {
	if d.worlds == nil {
		return "", false
	}
	return d.worlds.Task(name)
}

func (d *Daemon) recordEntry(typ, world string, payload map[string]any) (int64, error) {
	e, err := d.rec.Append(typ, world, payload)
	return e.Seq, err
}
