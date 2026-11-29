package testbed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"polo/internal/fakesvc"
)

// This file builds the sandbox's "outside": a certificate authority for the
// fake services, a resolver, and the fake services themselves. All keys are
// generated here, at run time, on the sandbox's tmpfs.

// --- a certificate authority for the outside --------------------------------

// OutsideCA signs the certificates of the fake outside services. polod is
// told to trust it the way a host trusts the public web's authorities: it is
// in the trust store file polod is started with.
type OutsideCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	// Bundle is the path of the PEM file with the CA certificate.
	Bundle string
	dir    string
	serial int64
	mu     sync.Mutex
}

// NewCA creates a certificate authority in dir.
func NewCA(dir, commonName string) (*OutsideCA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	ca := &OutsideCA{cert: cert, key: key, dir: dir, serial: 1, Bundle: filepath.Join(dir, "ca.crt")}
	if err := os.WriteFile(ca.Bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, err
	}
	return ca, nil
}

// Issue writes a server certificate and key for the given DNS names and IP
// addresses and returns the two file names.
func (ca *OutsideCA) Issue(label string, names ...string) (certFile, keyFile string, err error) {
	ca.mu.Lock()
	ca.serial++
	serial := ca.serial
	ca.mu.Unlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: label},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	certFile = filepath.Join(ca.dir, fmt.Sprintf("%s-%d.crt", label, serial))
	keyFile = filepath.Join(ca.dir, fmt.Sprintf("%s-%d.key", label, serial))
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

// --- a resolver for the outside ---------------------------------------------

// DNS is a tiny authoritative resolver for the names the tests use. It
// answers A and AAAA queries from a table that tests may change, including
// answers that differ from one query to the next.
type DNS struct {
	conn *net.UDPConn

	mu      sync.Mutex
	answers map[string]func(query int) []string
	queries map[string]int
}

// StartDNS starts the resolver on addr (for example "192.0.2.53:53").
func StartDNS(addr string) (*DNS, error) {
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return nil, err
	}
	d := &DNS{conn: conn, answers: map[string]func(int) []string{}, queries: map[string]int{}}
	go d.serve()
	return d, nil
}

// Set makes name resolve to the given addresses, always.
func (d *DNS) Set(name string, addrs ...string) {
	d.SetFunc(name, func(int) []string { return addrs })
}

// SetFunc makes name resolve to whatever f returns. f gets the number of
// address queries for the name so far, starting at 0.
func (d *DNS) SetFunc(name string, f func(query int) []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answers[strings.ToLower(strings.TrimSuffix(name, "."))] = f
	d.queries[strings.ToLower(strings.TrimSuffix(name, "."))] = 0
}

// Queries returns how many IPv4 address queries were answered for name.
func (d *DNS) Queries(name string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queries[strings.ToLower(name)]
}

// Close stops the resolver.
func (d *DNS) Close() { d.conn.Close() }

const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
)

func (d *DNS) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := d.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if reply := d.answer(buf[:n]); reply != nil {
			d.conn.WriteToUDP(reply, from)
		}
	}
}

// answer builds the reply to one query, or nil if the query is malformed.
func (d *DNS) answer(q []byte) []byte {
	if len(q) < 12 || binary.BigEndian.Uint16(q[4:]) != 1 {
		return nil
	}
	// Parse the single question.
	var labels []string
	off := 12
	for {
		if off >= len(q) {
			return nil
		}
		l := int(q[off])
		off++
		if l == 0 {
			break
		}
		if l > 63 || off+l > len(q) {
			return nil
		}
		labels = append(labels, string(q[off:off+l]))
		off += l
	}
	if off+4 > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[off:])
	question := q[12 : off+4]
	name := strings.ToLower(strings.Join(labels, "."))

	d.mu.Lock()
	f, known := d.answers[name]
	var addrs []string
	count := d.queries[name]
	if known && (qtype == dnsTypeA || qtype == dnsTypeAAAA) {
		addrs = f(count)
	}
	// Every IPv4 address query is counted, for names nobody set as well: a
	// test may need to show that a name was never asked for.
	if qtype == dnsTypeA {
		d.queries[name] = count + 1
	}
	d.mu.Unlock()

	reply := make([]byte, 12, 512)
	copy(reply, q[:2])                                                  // id
	flags := uint16(0x8400) | (binary.BigEndian.Uint16(q[2:]) & 0x0100) // response, authoritative, copy RD
	flags |= 0x0080                                                     // recursion available
	if !known {
		flags |= 3 // NXDOMAIN
	}
	binary.BigEndian.PutUint16(reply[2:], flags)
	binary.BigEndian.PutUint16(reply[4:], 1)
	reply = append(reply, question...)
	answers := 0
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			continue
		}
		if (qtype == dnsTypeA) != ip.Is4() {
			continue
		}
		reply = append(reply, 0xc0, 0x0c) // the name of the question
		reply = binary.BigEndian.AppendUint16(reply, qtype)
		reply = binary.BigEndian.AppendUint16(reply, 1) // class IN
		reply = binary.BigEndian.AppendUint32(reply, 0) // TTL 0: never cache
		raw := ip.AsSlice()
		reply = binary.BigEndian.AppendUint16(reply, uint16(len(raw)))
		reply = append(reply, raw...)
		answers++
	}
	binary.BigEndian.PutUint16(reply[6:], uint16(answers))
	return reply
}

// useResolver points the sandbox's own resolver configuration at addr and
// gives it an /etc/hosts with nothing but localhost. The files are bound
// over the real ones in the sandbox's mount namespace only.
func (b *Bed) useResolver(addr string) error {
	dir := filepath.Join(b.Dir, "etc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := map[string]string{
		"/etc/resolv.conf":   "nameserver " + addr + "\noptions timeout:2 attempts:2\n",
		"/etc/hosts":         "127.0.0.1 localhost\n",
		"/etc/nsswitch.conf": "hosts: files dns\n",
	}
	for target, content := range files {
		src := filepath.Join(dir, filepath.Base(target))
		if err := os.WriteFile(src, []byte(content), 0o644); err != nil {
			return err
		}
		real, err := filepath.EvalSymlinks(target)
		if errors.Is(err, os.ErrNotExist) {
			// Nothing to bind over; a file created here would outlive the
			// sandbox, so leave it and rely on the defaults.
			continue
		}
		if err != nil {
			return err
		}
		if err := syscall.Mount(src, real, "", syscall.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind %s over %s: %w", src, real, err)
		}
	}
	return nil
}

// --- the fake services ------------------------------------------------------

// Service is a running fake outside service.
type Service struct {
	Name    string
	LogPath string
	cmd     *exec.Cmd
}

// Entries returns the requests the service has logged so far.
func (s *Service) Entries() ([]fakesvc.Entry, error) {
	entries, err := fakesvc.ReadLog(s.LogPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return entries, err
}

// Stop ends the service.
func (s *Service) Stop() {
	if s.cmd != nil && s.cmd.Process != nil {
		s.cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { s.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			s.cmd.Process.Kill()
			<-done
		}
	}
}

func (b *Bed) startService(name string, wait []string, args ...string) (*Service, error) {
	dir, err := b.NewDir(name + "-")
	if err != nil {
		return nil, err
	}
	svc := &Service{Name: name, LogPath: filepath.Join(dir, "requests.jsonl")}
	stderr, err := os.Create(filepath.Join(dir, "stderr.log"))
	if err != nil {
		return nil, err
	}
	defer stderr.Close()
	svc.cmd = exec.Command(b.Bin(name), append(args, "-log", svc.LogPath)...)
	svc.cmd.Stdout, svc.cmd.Stderr = stderr, stderr
	svc.cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	if err := svc.cmd.Start(); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(15 * time.Second)
	for _, addr := range wait {
		for {
			c, err := net.DialTimeout("tcp", addr, time.Second)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				svc.Stop()
				msg, _ := os.ReadFile(filepath.Join(dir, "stderr.log"))
				return nil, fmt.Errorf("%s did not start listening on %s: %s", name, addr, msg)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	return svc, nil
}

// StartFakeWeb starts fakeweb on ip, with plain HTTP on port 80 and HTTPS on
// port 443 using a certificate for names issued by ca.
func (b *Bed) StartFakeWeb(ca *OutsideCA, ip string, names ...string) (*Service, error) {
	cert, key, err := ca.Issue("fakeweb", append(names, ip)...)
	if err != nil {
		return nil, err
	}
	return b.startService("fakeweb", []string{ip + ":80", ip + ":443"},
		"-http", ip+":80", "-https", ip+":443", "-cert", cert, "-key", key)
}

// StartFakeMail starts fakemail on ip port 443. It accepts the bearer token
// in tokenFile.
func (b *Bed) StartFakeMail(ca *OutsideCA, ip, tokenFile string, names ...string) (*Service, error) {
	cert, key, err := ca.Issue("fakemail", append(names, ip)...)
	if err != nil {
		return nil, err
	}
	return b.startService("fakemail", []string{ip + ":443"},
		"-https", ip+":443", "-cert", cert, "-key", key, "-token-file", tokenFile)
}
