// Package vault holds the owner's real credentials on the host.
//
// A secret is stored encrypted (AES-256-GCM) with a key that lives in a
// root-only file next to polod's other keys. Each secret is bound to one
// destination and to the header it travels in.
//
// A world never sees a secret. It gets a surrogate: a random token that
// means "the secret called X, for world W". The gatekeeper replaces the
// surrogate with the real value on an allowed request to the secret's
// destination, in the secret's header, and nowhere else. A surrogate is
// worthless to anyone who is not polod.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// TokenPattern matches surrogate tokens: "sgt_" and 40 hex digits.
var TokenPattern = regexp.MustCompile(`sgt_[0-9a-f]{40}`)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

// Secret is what is known about a secret without its value.
type Secret struct {
	Name string `json:"name"`
	// Host and Port are the destination the secret may be sent to, over
	// HTTPS only.
	Host string `json:"host"`
	Port int    `json:"port"`
	// Header is the request header the secret travels in.
	Header  string `json:"header"`
	Created string `json:"created"`
}

// stored is a secret on disk.
type stored struct {
	Secret
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Binding says that a world may use a secret, through a surrogate.
type Binding struct {
	World  string `json:"world"`
	Secret string `json:"secret"`
	Token  string `json:"token"`
}

type file struct {
	Secrets  map[string]*stored `json:"secrets"`
	Bindings []Binding          `json:"bindings"`
}

// Vault is the open vault.
type Vault struct {
	mu   sync.Mutex
	path string
	aead cipher.AEAD
	data file
	// byToken indexes the bindings.
	byToken map[string]Binding
	// onValue is told every real value the vault holds, so that the record
	// can refuse to write one.
	onValue func(value string)
}

// Open opens the vault file at path with the key in keyPath, creating both
// if they do not exist. onValue is called with every real secret value, now
// and whenever one is added.
func Open(path, keyPath string, onValue func(string)) (*Vault, error) {
	key, err := os.ReadFile(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := writeFile(keyPath, key, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("vault key %s: want 32 bytes, got %d", keyPath, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	v := &Vault{path: path, aead: aead, onValue: onValue, byToken: map[string]Binding{}}
	v.data.Secrets = map[string]*stored{}

	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &v.data); err != nil {
			return nil, fmt.Errorf("vault %s: %w", path, err)
		}
		if v.data.Secrets == nil {
			v.data.Secrets = map[string]*stored{}
		}
	}
	for _, b := range v.data.Bindings {
		v.byToken[b.Token] = b
	}
	// Every stored secret must decrypt: a vault that does not match its
	// key is not used.
	for name, s := range v.data.Secrets {
		value, err := v.decrypt(s)
		if err != nil {
			return nil, fmt.Errorf("vault: secret %s cannot be decrypted with this key: %w", name, err)
		}
		if onValue != nil {
			onValue(value)
		}
	}
	return v, nil
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (v *Vault) save() error {
	data, err := json.MarshalIndent(&v.data, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(v.path, append(data, '\n'), 0o600)
}

// aad binds a ciphertext to the secret's name and destination, so that an
// entry of the vault file cannot be moved to another name or host.
func aad(s *Secret) []byte {
	return []byte(fmt.Sprintf("%s\x00%s\x00%d\x00%s", s.Name, s.Host, s.Port, s.Header))
}

func (v *Vault) decrypt(s *stored) (string, error) {
	nonce, err := base64.StdEncoding.DecodeString(s.Nonce)
	if err != nil {
		return "", err
	}
	ct, err := base64.StdEncoding.DecodeString(s.Ciphertext)
	if err != nil {
		return "", err
	}
	plain, err := v.aead.Open(nil, nonce, ct, aad(&s.Secret))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// CheckValue reports whether a string can be stored as a secret: it must fit
// in one header line and be long enough to be recognised reliably.
func CheckValue(value string) error {
	if len(value) < 8 || len(value) > 4096 {
		return errors.New("a secret is 8 to 4096 bytes long")
	}
	if !utf8.ValidString(value) {
		return errors.New("a secret must be valid UTF-8")
	}
	for _, c := range value {
		if c < 0x20 || c == 0x7f {
			return errors.New("a secret must not contain control characters or line breaks")
		}
	}
	if TokenPattern.MatchString(value) {
		return errors.New("a secret must not look like a surrogate token")
	}
	return nil
}

var headerRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// Put stores a secret, replacing one of the same name. Bindings to the name
// stay.
func (v *Vault) Put(name, value, host string, port int, header string) (Secret, error) {
	if !nameRE.MatchString(name) {
		return Secret{}, fmt.Errorf("%q is not a valid secret name (lower-case letters, digits and '-')", name)
	}
	if err := CheckValue(value); err != nil {
		return Secret{}, err
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.ContainsAny(host, "/:*@ ") {
		return Secret{}, errors.New("a secret needs the host name of its one destination")
	}
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return Secret{}, errors.New("bad port")
	}
	if header == "" {
		header = "Authorization"
	}
	if !headerRE.MatchString(header) {
		return Secret{}, fmt.Errorf("%q is not a header name", header)
	}
	s := &stored{Secret: Secret{Name: name, Host: host, Port: port, Header: header, Created: time.Now().UTC().Format(time.RFC3339)}}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Secret{}, err
	}
	s.Nonce = base64.StdEncoding.EncodeToString(nonce)
	s.Ciphertext = base64.StdEncoding.EncodeToString(v.aead.Seal(nil, nonce, []byte(value), aad(&s.Secret)))

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.onValue != nil {
		// Before the value can be used anywhere, the record knows never to
		// write it.
		v.onValue(value)
	}
	v.data.Secrets[name] = s
	if err := v.save(); err != nil {
		return Secret{}, err
	}
	return s.Secret, nil
}

// Delete removes a secret and every binding to it.
func (v *Vault) Delete(name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.data.Secrets[name]; !ok {
		return fmt.Errorf("no secret named %s", name)
	}
	delete(v.data.Secrets, name)
	kept := v.data.Bindings[:0]
	for _, b := range v.data.Bindings {
		if b.Secret == name {
			delete(v.byToken, b.Token)
			continue
		}
		kept = append(kept, b)
	}
	v.data.Bindings = kept
	return v.save()
}

// List returns the secrets, without values, sorted by name.
func (v *Vault) List() []Secret {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]Secret, 0, len(v.data.Secrets))
	for _, s := range v.data.Secrets {
		out = append(out, s.Secret)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Bindings returns all bindings without their tokens, sorted.
func (v *Vault) Bindings() []Binding {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]Binding, 0, len(v.data.Bindings))
	for _, b := range v.data.Bindings {
		out = append(out, Binding{World: b.World, Secret: b.Secret})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].World != out[j].World {
			return out[i].World < out[j].World
		}
		return out[i].Secret < out[j].Secret
	})
	return out
}

// Bind lets a world use a secret and returns the world's surrogate for it.
// Binding twice returns the same surrogate.
func (v *Vault) Bind(world, secret string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.data.Secrets[secret]; !ok {
		return "", fmt.Errorf("no secret named %s", secret)
	}
	for _, b := range v.data.Bindings {
		if b.World == world && b.Secret == secret {
			return b.Token, nil
		}
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	b := Binding{World: world, Secret: secret, Token: "sgt_" + hex.EncodeToString(raw)}
	v.data.Bindings = append(v.data.Bindings, b)
	v.byToken[b.Token] = b
	if err := v.save(); err != nil {
		return "", err
	}
	return b.Token, nil
}

// Unbind takes a secret away from a world. Its surrogate stops meaning
// anything.
func (v *Vault) Unbind(world, secret string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	kept := v.data.Bindings[:0]
	found := false
	for _, b := range v.data.Bindings {
		if b.World == world && b.Secret == secret {
			delete(v.byToken, b.Token)
			found = true
			continue
		}
		kept = append(kept, b)
	}
	v.data.Bindings = kept
	if !found {
		return fmt.Errorf("world %s has no binding to %s", world, secret)
	}
	return v.save()
}

// UnbindWorld removes every binding of a world, for example when it is
// discarded.
func (v *Vault) UnbindWorld(world string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	kept := v.data.Bindings[:0]
	for _, b := range v.data.Bindings {
		if b.World == world {
			delete(v.byToken, b.Token)
			continue
		}
		kept = append(kept, b)
	}
	v.data.Bindings = kept
	return v.save()
}

// Surrogate describes one surrogate a world holds.
type Surrogate struct {
	Secret string `json:"secret"`
	Token  string `json:"surrogate"`
	// Env is the environment variable the token is offered in.
	Env    string `json:"env"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Header string `json:"header"`
}

// EnvName is the environment variable a secret's surrogate is offered in.
func EnvName(secret string) string {
	return "POLO_SECRET_" + strings.ToUpper(strings.ReplaceAll(secret, "-", "_"))
}

// SurrogatesOf returns the surrogates a world holds, sorted by secret name.
func (v *Vault) SurrogatesOf(world string) []Surrogate {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []Surrogate
	for _, b := range v.data.Bindings {
		if b.World != world {
			continue
		}
		s, ok := v.data.Secrets[b.Secret]
		if !ok {
			continue
		}
		out = append(out, Surrogate{Secret: b.Secret, Token: b.Token, Env: EnvName(b.Secret), Host: s.Host, Port: s.Port, Header: s.Header})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Secret < out[j].Secret })
	return out
}

// Lookup says what a surrogate token stands for: the world it was issued to
// and the secret, with its destination. A token that was never issued, or
// whose binding or secret is gone, is not found.
func (v *Vault) Lookup(token string) (world string, secret Secret, ok bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	b, found := v.byToken[token]
	if !found {
		return "", Secret{}, false
	}
	s, found := v.data.Secrets[b.Secret]
	if !found {
		return "", Secret{}, false
	}
	return b.World, s.Secret, true
}

// Reveal returns the real value of a secret. Only the gatekeeper calls it,
// at the moment a request leaves.
func (v *Vault) Reveal(name string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, ok := v.data.Secrets[name]
	if !ok {
		return "", fmt.Errorf("no secret named %s", name)
	}
	return v.decrypt(s)
}

// SecretsAt returns the secrets bound to a destination.
func (v *Vault) SecretsAt(host string, port int) []Secret {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []Secret
	for _, s := range v.data.Secrets {
		if s.Host == host && s.Port == port {
			out = append(out, s.Secret)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// TokenFor returns the surrogate a world holds for a secret.
func (v *Vault) TokenFor(world, secret string) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, b := range v.data.Bindings {
		if b.World == world && b.Secret == secret {
			return b.Token, true
		}
	}
	return "", false
}
