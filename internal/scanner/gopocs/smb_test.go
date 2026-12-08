package gopocs

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dddd-next/internal/types"
)

func TestSMBCredentialsAgainstLocalServer(t *testing.T) {
	host, port := startTestSMBServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for _, tt := range []struct {
		name string
		cred Credential
		want bool
	}{
		{"wrong password", Credential{User: "testuser", Pass: "wrong"}, false},
		{"unknown user", Credential{User: "unknown", Pass: "test-password"}, false},
		{"valid credential", Credential{User: "testuser", Pass: "test-password"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ok, err := (smbCracker{}).Try(ctx, host, port, tt.cred, 3*time.Second)
			if err != nil || ok != tt.want {
				t.Fatalf("SMB authentication: ok=%v err=%v, want %v/nil", ok, err, tt.want)
			}
		})
	}

	for _, tt := range []struct {
		name   string
		dict   string
		custom []string
	}{
		{"rejected credential does not stop dictionary", "testuser : wrong\ntestuser : test-password\ntestuser : wrong-again\n", nil},
		{"custom credentials honor documented format", "unknown : wrong\n", []string{"testuser:wrong", "testuser:test-password"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "smb.txt"), []byte(tt.dict), 0600); err != nil {
				t.Fatal(err)
			}
			opts := DefaultOptions(dir)
			opts.CustomCreds = tt.custom
			engine := New(opts)
			var findings []types.Finding
			for f := range engine.Run(ctx, []Endpoint{{Host: host, Port: port, Service: "smb"}}) {
				findings = append(findings, f)
			}
			if len(findings) != 1 {
				t.Fatalf("want one SMB credential finding after initial rejection, got %+v", findings)
			}
			f := findings[0]
			if f.ID != "weak-credential-smb" || f.Severity != types.SeverityHigh || f.Detail != `username="testuser" password="test-password"` {
				t.Fatalf("unexpected SMB finding: %+v", f)
			}
		})
	}
}

// Reuse an installed Impacket server for real SMB2/NTLM exchanges; Go-only
// environments still run the status-code regression without a Python dependency.
func startTestSMBServer(t *testing.T) (string, int) {
	t.Helper()
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("SMB integration requires an installed Python with Impacket")
	}
	if err := exec.Command(python, "-c", "import impacket.smbserver").Run(); err != nil {
		t.Skip("SMB integration requires an installed Impacket")
	}
	cmd := exec.Command(python, "-u", "-c", `
import configparser
from impacket.smbserver import SMBSERVER
from impacket import smb3structs
from impacket.nt_errors import STATUS_SUCCESS, STATUS_MORE_PROCESSING_REQUIRED
from impacket.ntlm import compute_lmhash, compute_nthash
config = configparser.ConfigParser()
config['global'] = {
    'server_name': 'DDDDTEST', 'server_os': 'Local SMB fixture',
    'server_domain': 'WORKGROUP', 'log_file': 'None',
    'credentials_file': '', 'challenge': '4141414141414141',
    'SMB2Support': 'True', 'anonymous_logon': 'False',
}
server = SMBSERVER(('127.0.0.1', 0), config_parser=config)
server.processConfigFile()
# Impacket emits SESSION_SETUP bodies for rejections; MS-SMB2 2.2.2 requires ERROR bodies.
def session_setup(*args):
    commands, packets, status = original_setup(*args)
    if status not in (STATUS_SUCCESS, STATUS_MORE_PROCESSING_REQUIRED):
        commands = [smb3structs.SMB2Error()]
    return commands, packets, status
original_setup = server.hookSmb2Command(smb3structs.SMB2_SESSION_SETUP, session_setup)
server.addCredential('testuser', 0, compute_lmhash('test-password'), compute_nthash('test-password'))
print(server.server_address[1], flush=True)
server.serve_forever()
`)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- strings.TrimSpace(line)
	}()
	select {
	case line := <-ready:
		port, err := strconv.Atoi(line)
		if err != nil || port < 1 || port > 65535 {
			t.Fatalf("SMB fixture did not return a listening port: %q", line)
		}
		return "127.0.0.1", port
	case <-time.After(10 * time.Second):
		t.Fatal("SMB fixture startup timed out")
		return "", 0
	}
}
