package gopocs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dddd-next/internal/types"

	smb2 "github.com/projectdiscovery/go-smb2"
	"golang.org/x/crypto/ssh"
)

func TestToFindingCredentialDetail(t *testing.T) {
	e := New(DefaultOptions(""))

	userPass := e.toFinding(job{service: "mysql", ep: Endpoint{Host: "192.0.2.10", Port: 3306}}, Credential{User: "root", Pass: "123456"})
	if userPass.Detail != `username="root" password="123456"` {
		t.Errorf("user+pass Detail = %q", userPass.Detail)
	}

	passOnly := e.toFinding(job{service: "redis", ep: Endpoint{Host: "h", Port: 6379}}, Credential{Pass: "redispass"})
	if passOnly.Detail != `password="redispass"` {
		t.Errorf("password-only Detail = %q", passOnly.Detail)
	}

	emptyPass := e.toFinding(job{service: "mysql", ep: Endpoint{Host: "h", Port: 3306}}, Credential{User: "root", Pass: ""})
	if !strings.Contains(emptyPass.Detail, `username="root"`) || !strings.Contains(emptyPass.Detail, "空密码") {
		t.Errorf("empty-password Detail should label the empty password, got %q", emptyPass.Detail)
	}
}

func TestParseDict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "d.txt")
	content := "root : 123456\nadmin : admin\n\n# comment\nredispass\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	creds, err := ParseDict(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 3 {
		t.Fatalf("want 3 creds (blank+comment skipped), got %d: %v", len(creds), creds)
	}
	if creds[0] != (Credential{User: "root", Pass: "123456"}) {
		t.Errorf("creds[0] = %v, want root/123456", creds[0])
	}
	if creds[2] != (Credential{User: "", Pass: "redispass"}) {
		t.Errorf("creds[2] = %v, want password-only redispass", creds[2])
	}
}

func TestCustomCredentialFormatsPreserveLegacyDictionary(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "smb.txt"), []byte("legacy : password\npassword:with:colons\n"), 0600); err != nil {
		t.Fatal(err)
	}
	opts := DefaultOptions(dir)
	opts.CustomCreds = []string{"user:pass", "user : spaced", "user:part:rest", "empty:", "password-only", "  "}
	got := New(opts).loadDicts([]job{{service: "smb"}})["smb"]
	want := []Credential{
		{User: "user", Pass: "pass"},
		{User: "user", Pass: "spaced"},
		{User: "user", Pass: "part:rest"},
		{User: "empty", Pass: ""},
		{Pass: "password-only"},
		{User: "legacy", Pass: "password"},
		{Pass: "password:with:colons"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("credentials = %#v, want %#v", got, want)
	}
}

func TestRoutableJobsSkipsUnhandledPorts(t *testing.T) {
	e := New(DefaultOptions(""))
	eps := []Endpoint{
		{Host: "1.2.3.4", Port: 22},   // ssh -> routable
		{Host: "1.2.3.4", Port: 8080}, // web -> no cracker, skipped
		{Host: "1.2.3.4", Port: 3306}, // mysql -> routable
		{Host: "1.2.3.4", Port: 6379}, // redis -> routable
	}
	jobs := e.routableJobs(eps)
	if len(jobs) != 3 {
		t.Fatalf("want 3 jobs (8080 skipped), got %v", jobs)
	}
}

func TestSSHCrackerAgainstLocalServer(t *testing.T) {
	host, port := startTestSSHServer(t, "root", "s3cret")
	cr := sshCracker{}
	ctx := context.Background()

	ok, err := cr.Try(ctx, host, port, Credential{User: "root", Pass: "s3cret"}, 3*time.Second)
	if err != nil || !ok {
		t.Fatalf("correct cred: ok=%v err=%v, want true/nil", ok, err)
	}

	ok, err = cr.Try(ctx, host, port, Credential{User: "root", Pass: "wrong"}, 3*time.Second)
	if err != nil || ok {
		t.Fatalf("wrong cred: ok=%v err=%v, want false/nil", ok, err)
	}
}

func TestEngineRunEndToEndSSH(t *testing.T) {
	host, port := startTestSSHServer(t, "root", "toor")

	dir := t.TempDir()
	dict := "root : wrong\nroot : toor\nroot : nope\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh.txt"), []byte(dict), 0o644); err != nil {
		t.Fatal(err)
	}

	e := New(DefaultOptions(dir))
	e.servicePorts = map[int]string{port: "ssh"} // route the ephemeral port to ssh

	var findings []types.Finding
	for f := range e.Run(context.Background(), []Endpoint{{Host: host, Port: port}}) {
		findings = append(findings, f)
	}

	if len(findings) != 1 {
		t.Fatalf("want exactly 1 finding (StopOnFirst), got %d: %v", len(findings), findings)
	}
	if findings[0].Severity != types.SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
	if findings[0].ID != "weak-credential-ssh" {
		t.Errorf("id = %q, want weak-credential-ssh", findings[0].ID)
	}
}

type panicCracker struct{}

func (panicCracker) Service() string { return "panic" }

func (panicCracker) Try(context.Context, string, int, Credential, time.Duration) (bool, error) {
	panic("simulated protocol parser panic")
}

func TestEngineRunRecoversFromCrackerPanic(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "panic.txt"), []byte("admin : admin\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	e := New(DefaultOptions(dir))
	e.crackers["panic"] = panicCracker{}
	e.servicePorts[65001] = "panic"

	for range e.Run(context.Background(), []Endpoint{{Host: "127.0.0.1", Port: 65001}}) {
		t.Fatal("panic cracker should not emit findings")
	}
}

// startTestSSHServer spins up an in-process SSH server accepting one user/pass,
// so the cracker is exercised against a real handshake without external deps.
func startTestSSHServer(t *testing.T, user, pass string) (string, int) {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == user && string(p) == pass {
				return nil, nil
			}
			return nil, fmt.Errorf("auth denied")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				sshConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					_ = c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "no sessions")
				}
				_ = sshConn.Close()
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func TestRoutableJobsRoutesDBPorts(t *testing.T) {
	e := New(DefaultOptions(""))
	jobs := e.routableJobs([]Endpoint{
		{Host: "1.2.3.4", Port: 1433},  // mssql
		{Host: "1.2.3.4", Port: 1521},  // oracle
		{Host: "1.2.3.4", Port: 27017}, // mongodb
		{Host: "1.2.3.4", Port: 9999},  // no cracker, skipped
	})
	if len(jobs) != 3 {
		t.Fatalf("want 3 jobs (mssql+oracle+mongodb), got %v", jobs)
	}
	svc := map[string]bool{}
	for _, j := range jobs {
		svc[j.service] = true
	}
	if !svc["mssql"] || !svc["oracle"] || !svc["mongodb"] {
		t.Errorf("want mssql+oracle+mongodb routed, got %v", svc)
	}
}

func TestMSSQLAuthFailureDetection(t *testing.T) {
	if !isMSSQLAuthFailure(errors.New("mssql: Login failed for user 'sa'.")) {
		t.Error("login-failed (18456) should be an auth failure")
	}
	if isMSSQLAuthFailure(errors.New("dial tcp: i/o timeout")) {
		t.Error("connection timeout must not be treated as auth failure")
	}
}

func TestOracleAuthAndServiceDetection(t *testing.T) {
	if !isOracleAuthFailure(errors.New("ORA-01017: invalid username/password; logon denied")) {
		t.Error("ORA-01017 should be an auth failure")
	}
	if isOracleAuthFailure(errors.New("ORA-12514: TNS:listener does not know of service")) {
		t.Error("ORA-12514 is service-missing, not an auth failure")
	}
	if !isOracleServiceMissing(errors.New("ORA-12514: TNS:listener does not currently know of service requested")) {
		t.Error("ORA-12514 should be detected as service-missing")
	}
}

func TestMongoAuthFailureDetection(t *testing.T) {
	if !isMongoAuthFailure(errors.New("auth error: (AuthenticationFailed) Authentication failed.")) {
		t.Error("AuthenticationFailed should be an auth failure")
	}
	if isMongoAuthFailure(errors.New("server selection error: context deadline exceeded")) {
		t.Error("connection/timeout error must not be treated as auth failure")
	}
}

func TestRoutableJobsUsesDetectedService(t *testing.T) {
	e := New(DefaultOptions(""))
	jobs := e.routableJobs([]Endpoint{
		{Host: "1.2.3.4", Port: 2222, Service: "ssh"},    // ssh on a non-standard port
		{Host: "1.2.3.4", Port: 16379, Service: "redis"}, // redis on a non-standard port
		{Host: "1.2.3.4", Port: 8080, Service: "http"},   // http: no cracker, skipped
	})
	if len(jobs) != 2 {
		t.Fatalf("want 2 jobs (ssh+redis routed by detected service), got %v", jobs)
	}
	svc := map[string]bool{}
	for _, j := range jobs {
		svc[j.service] = true
	}
	if !svc["ssh"] || !svc["redis"] {
		t.Errorf("want ssh+redis routed by Service, got %v", svc)
	}
}

func TestSMBAuthFailureDetection(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"logon failure", &smb2.ResponseError{Code: 0xC000006D}, true},
		{"wrong password", &smb2.ResponseError{Code: 0xC000006A}, true},
		{"unknown user", &smb2.ResponseError{Code: 0xC0000064}, true},
		{"access denied", &smb2.ResponseError{Code: 0xC0000022}, true},
		{"disabled account", &smb2.ResponseError{Code: 0xC0000072}, true},
		{"expired password", &smb2.ResponseError{Code: 0xC0000071}, true},
		{"wrapped rejection", fmt.Errorf("SMB login: %w", &smb2.ResponseError{Code: 0xC000006D}), true},
		{"locked account stops attempts", &smb2.ResponseError{Code: 0xC0000234}, false},
		{"protocol unsupported", &smb2.ResponseError{Code: 0xC00000BB}, false},
		{"transport failure", errors.New("dial tcp: connection refused"), false},
		{"no error", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSMBAuthFailure(tt.err); got != tt.want {
				t.Fatalf("isSMBAuthFailure(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestRoutableJobsIncludesProbeOnly(t *testing.T) {
	e := New(DefaultOptions(""))
	e.probes["xprobe"] = func(context.Context, string, int, time.Duration) (*types.Finding, error) { return nil, nil }
	e.servicePorts[65000] = "xprobe"
	jobs := e.routableJobs([]Endpoint{{Host: "1.2.3.4", Port: 65000}})
	if len(jobs) != 1 || jobs[0].service != "xprobe" {
		t.Fatalf("probe-only service should be routable, got %v", jobs)
	}
}

func TestRoutableJobsRoutesUnauthPorts(t *testing.T) {
	e := New(DefaultOptions(""))
	jobs := e.routableJobs([]Endpoint{
		{Host: "1.2.3.4", Port: 11211}, // memcached (probe)
		{Host: "1.2.3.4", Port: 5555},  // adb (probe)
	})
	if len(jobs) != 2 {
		t.Fatalf("want 2 jobs (memcached+adb probes), got %v", jobs)
	}
	svc := map[string]bool{}
	for _, j := range jobs {
		svc[j.service] = true
	}
	if !svc["memcached"] || !svc["adb"] {
		t.Errorf("want memcached+adb routed, got %v", svc)
	}
}

func TestRoutableJobsRoutesRDP(t *testing.T) {
	e := New(DefaultOptions(""))
	jobs := e.routableJobs([]Endpoint{{Host: "1.2.3.4", Port: 3389}})
	if len(jobs) != 1 || jobs[0].service != "rdp" {
		t.Fatalf("3389 should route to rdp, got %v", jobs)
	}
}

func TestRoutableJobsRoutesTelnet(t *testing.T) {
	e := New(DefaultOptions(""))
	jobs := e.routableJobs([]Endpoint{{Host: "1.2.3.4", Port: 23}})
	if len(jobs) != 1 || jobs[0].service != "telnet" {
		t.Fatalf("23 should route to telnet, got %v", jobs)
	}
	// telnet must have both a brute-force cracker and an unauthorized-access probe.
	if _, ok := e.crackers["telnet"]; !ok {
		t.Error("telnet cracker not registered")
	}
	if _, ok := e.probes["telnet"]; !ok {
		t.Error("telnet probe not registered")
	}
}

func TestRoutableJobsRoutesNetBIOS(t *testing.T) {
	e := New(DefaultOptions(""))
	jobs := e.routableJobs([]Endpoint{{Host: "1.2.3.4", Port: 139}})
	if len(jobs) != 1 || jobs[0].service != "netbios" {
		t.Fatalf("139 should route to netbios, got %v", jobs)
	}
	if _, ok := e.probes["netbios"]; !ok {
		t.Error("netbios probe not registered")
	}
}

func TestParseNetBios(t *testing.T) {
	// Minimal NBNS node-status reply: 57-byte header, 1 name entry (18 bytes).
	input := make([]byte, 57+18)
	input[56] = 1 // one name
	copy(input[57:72], []byte("TESTPC         "))
	input[72] = 0x00 // flag 0x00
	input[73] = 0x04 // name_flags < 128 -> unique -> WorkstationService
	input[74] = 0x00

	info, err := parseNetBios(input)
	if err != nil {
		t.Fatalf("parseNetBios: %v", err)
	}
	if info.WorkstationService != "TESTPC" {
		t.Errorf("WorkstationService = %q, want TESTPC", info.WorkstationService)
	}
	if info.String() == "" {
		t.Error("String() should be non-empty when a name was parsed")
	}
}

func TestParseNTLMNoPanic(t *testing.T) {
	// Malformed/short responses must return an error, never panic.
	for _, in := range [][]byte{nil, []byte("short"), []byte("NTLMSSP\x00\x02"), make([]byte, 60)} {
		if _, err := parseNTLM(in); err == nil && len(in) < 47 {
			t.Errorf("parseNTLM(%q) should error on short input", in)
		}
	}
}
