package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// maxOwnerBody bounds a request body on the owner socket.
const maxOwnerBody = 4 << 20

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

// apiError is an error with an HTTP status and optional structured detail.
type apiError struct {
	status int
	msg    string
	detail any
}

func (e *apiError) Error() string { return e.msg }

func errStatus(status int, format string, args ...any) *apiError {
	return &apiError{status: status, msg: fmt.Sprintf(format, args...)}
}

func errBadRequest(format string, args ...any) *apiError {
	return errStatus(http.StatusBadRequest, format, args...)
}

func errNotFound(format string, args ...any) *apiError {
	return errStatus(http.StatusNotFound, format, args...)
}

func errConflict(format string, args ...any) *apiError {
	return errStatus(http.StatusConflict, format, args...)
}

func writeError(w http.ResponseWriter, err error) {
	var ae *apiError
	if !errors.As(err, &ae) {
		ae = &apiError{status: http.StatusInternalServerError, msg: err.Error()}
	}
	body := map[string]any{"error": ae.msg}
	if ae.detail != nil {
		body["detail"] = ae.detail
	}
	writeJSON(w, ae.status, body)
}

// readJSON decodes a bounded JSON body into v. Unknown fields are an error,
// so a mistyped option is never silently ignored.
func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxOwnerBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errBadRequest("the request has no body")
		}
		return errBadRequest("bad request body: %v", err)
	}
	return nil
}

// handler adapts a function that returns a value or an error.
func handler(fn func(r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		out, err := fn(r)
		if err != nil {
			writeError(w, err)
			return
		}
		if out == nil {
			out = map[string]any{"ok": true}
		}
		writeJSON(w, http.StatusOK, out)
	}
}
