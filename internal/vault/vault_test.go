package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func open(t *testing.T, dir string, seen *[]string) *Vault {
	t.Helper()
	v, err := Open(filepath.Join(dir, "vault.json"), filepath.Join(dir, "vault.key"), func(value string) {
		if seen != nil {
			*seen = append(*seen, value)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSecretsAreEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	var seen []string
	v := open(t, dir, &seen)
	value := "s3cr3t-" + strings.Repeat("ab", 16)
	s, err := v.Put("mail-token", value, "Mail.Example.Test.", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "mail.example.test" || s.Port != 443 || s.Header != "Authorization" {
		t.Fatalf("defaults: %+v", s)
	}
	if len(seen) != 1 || seen[0] != value {
		t.Fatalf("the record guard was told %v", seen)
	}
	for _, name := range []string{"vault.json", "vault.key"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(value)) || bytes.Contains(data, []byte("s3cr3t")) {
			t.Fatalf("%s holds the secret in the clear", name)
		}
		st, _ := os.Stat(filepath.Join(dir, name))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s has mode %v, want 0600", name, st.Mode().Perm())
		}
	}
	if got, err := v.Reveal("mail-token"); err != nil || got != value {
		t.Fatalf("Reveal: %q, %v", got, err)
	}

	// A second open with the same key finds the same value and tells the guard.
	seen = nil
	v2 := open(t, dir, &seen)
	if got, _ := v2.Reveal("mail-token"); got != value || len(seen) != 1 {
		t.Fatalf("after reopening: %q, guard %v", got, seen)
	}
	// List never has values.
	for _, s := range v2.List() {
		if strings.Contains(s.Name+s.Host+s.Header, "s3cr3t") {
			t.Fatal("List leaks a value")
		}
	}
}

func TestWrongKeyOrMovedEntryIsRefused(t *testing.T) {
	dir := t.TempDir()
	v := open(t, dir, nil)
	if _, err := v.Put("a", "value-number-one", "a.example.test", 443, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put("b", "value-number-two", "b.example.test", 443, ""); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vault.json")
	original, _ := os.ReadFile(path)

	// Another key.
	os.WriteFile(filepath.Join(dir, "other.key"), bytes.Repeat([]byte{7}, 32), 0o600)
	if _, err := Open(path, filepath.Join(dir, "other.key"), nil); err == nil {
		t.Fatal("a vault opened with the wrong key")
	}
	// An entry moved to another destination: the ciphertext is bound to
	// the name, host, port and header it was stored for.
	moved := bytes.Replace(original, []byte("a.example.test"), []byte("evil.example.test"), 1)
	os.WriteFile(path, moved, 0o600)
	if _, err := Open(path, filepath.Join(dir, "vault.key"), nil); err == nil {
		t.Fatal("a vault with a re-pointed secret was accepted")
	}
	os.WriteFile(path, original, 0o600)
	if _, err := Open(path, filepath.Join(dir, "vault.key"), nil); err != nil {
		t.Fatalf("the original vault no longer opens: %v", err)
	}
}

func TestBindingsAndSurrogates(t *testing.T) {
	v := open(t, t.TempDir(), nil)
	if _, err := v.Bind("home", "missing"); err == nil {
		t.Fatal("bound a secret that does not exist")
	}
	v.Put("mail-token", "value-number-one", "mail.example.test", 443, "")
	v.Put("web-key", "value-number-two", "web.example.test", 8443, "X-Api-Key")

	tok, err := v.Bind("home", "mail-token")
	if err != nil || !TokenPattern.MatchString(tok) || len(tok) != 44 {
		t.Fatalf("Bind: %q, %v", tok, err)
	}
	if again, _ := v.Bind("home", "mail-token"); again != tok {
		t.Fatal("binding twice gave a different surrogate")
	}
	other, _ := v.Bind("fork", "mail-token")
	if other == tok {
		t.Fatal("two worlds share a surrogate")
	}
	world, secret, ok := v.Lookup(tok)
	if !ok || world != "home" || secret.Name != "mail-token" || secret.Host != "mail.example.test" {
		t.Fatalf("Lookup: %q %+v %v", world, secret, ok)
	}
	if _, _, ok := v.Lookup("sgt_" + strings.Repeat("0", 40)); ok {
		t.Fatal("an unissued token was found")
	}
	if got, ok := v.TokenFor("home", "mail-token"); !ok || got != tok {
		t.Fatal("TokenFor")
	}
	if at := v.SecretsAt("web.example.test", 8443); len(at) != 1 || at[0].Name != "web-key" {
		t.Fatalf("SecretsAt: %+v", at)
	}
	if at := v.SecretsAt("web.example.test", 443); len(at) != 0 {
		t.Fatalf("SecretsAt on another port: %+v", at)
	}
	sur := v.SurrogatesOf("home")
	if len(sur) != 1 || sur[0].Env != "POLO_SECRET_MAIL_TOKEN" || sur[0].Token != tok {
		t.Fatalf("SurrogatesOf: %+v", sur)
	}
	for _, b := range v.Bindings() {
		if b.Token != "" {
			t.Fatal("Bindings() exposes tokens")
		}
	}

	// Unbind, delete, and discard of a world all end a surrogate.
	if err := v.Unbind("home", "mail-token"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := v.Lookup(tok); ok {
		t.Fatal("an unbound surrogate is still found")
	}
	if err := v.Unbind("home", "mail-token"); err == nil {
		t.Fatal("unbinding twice succeeded")
	}
	if err := v.Delete("mail-token"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := v.Lookup(other); ok {
		t.Fatal("the surrogate of a deleted secret is still found")
	}
	tok2, _ := v.Bind("fork", "web-key")
	v.UnbindWorld("fork")
	if _, _, ok := v.Lookup(tok2); ok {
		t.Fatal("the surrogate of a discarded world is still found")
	}
}

func TestPutRejectsBadInput(t *testing.T) {
	v := open(t, t.TempDir(), nil)
	bad := []struct{ name, value, host, header string }{
		{"Bad_Name", "long-enough-value", "a.example.test", ""},
		{"ok", "short", "a.example.test", ""},
		{"ok", "has\nnewline-in-it", "a.example.test", ""},
		{"ok", "sgt_" + strings.Repeat("a", 40), "a.example.test", ""},
		{"ok", "long-enough-value", "", ""},
		{"ok", "long-enough-value", "*.example.test", ""},
		{"ok", "long-enough-value", "https://a.example.test/", ""},
		{"ok", "long-enough-value", "a.example.test", "Bad Header"},
	}
	for _, c := range bad {
		if _, err := v.Put(c.name, c.value, c.host, 0, c.header); err == nil {
			t.Errorf("Put(%q, %q, %q, %q) succeeded", c.name, c.value, c.host, c.header)
		}
	}
	if len(v.List()) != 0 {
		t.Fatal("a rejected secret was stored")
	}
}
