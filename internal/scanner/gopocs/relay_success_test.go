package gopocs

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The peer is a real protocol endpoint. The relay implements only the transport
// contract, so bypassing it or sending the wrong permission still fails the test.
func TestNativeLoginSucceedsThroughRelay(t *testing.T) {
	for _, service := range []string{"ftp", "ssh"} {
		t.Run(service, func(t *testing.T) {
			target, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			cred := Credential{User: "test-user", Pass: "test-password"}
			var cracker Cracker
			var serve func(net.Conn) error
			if service == "ftp" {
				cracker = ftpCracker{}
				serve = func(c net.Conn) error {
					defer c.Close()
					_, _ = fmt.Fprint(c, "220 Test FTP\r\n")
					scanner := bufio.NewScanner(c)
					for scanner.Scan() {
						line := scanner.Text()
						switch {
						case line == "USER "+cred.User:
							_, _ = fmt.Fprint(c, "331 Password required\r\n")
						case line == "PASS "+cred.Pass:
							_, _ = fmt.Fprint(c, "230 Logged in\r\n")
						case line == "FEAT":
							_, _ = fmt.Fprint(c, "211 End\r\n")
						case line == "QUIT":
							_, _ = fmt.Fprint(c, "221 Bye\r\n")
							return nil
						case strings.HasPrefix(line, "OPTS ") || strings.HasPrefix(line, "TYPE "):
							_, _ = fmt.Fprint(c, "200 OK\r\n")
						default:
							return fmt.Errorf("unexpected FTP command %q", strings.Fields(line)[0])
						}
					}
					return scanner.Err()
				}
			} else {
				cracker = sshCracker{}
				_, key, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				signer, err := ssh.NewSignerFromKey(key)
				if err != nil {
					t.Fatal(err)
				}
				config := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
					if c.User() != cred.User || string(password) != cred.Pass {
						return nil, fmt.Errorf("wrong credential")
					}
					return nil, nil
				}}
				config.AddHostKey(signer)
				serve = func(c net.Conn) error {
					defer c.Close()
					server, channels, requests, err := ssh.NewServerConn(c, config)
					if err != nil {
						return err
					}
					defer server.Close()
					go ssh.DiscardRequests(requests)
					for channel := range channels {
						_ = channel.Reject(ssh.Prohibited, "no channels")
					}
					return nil
				}
			}
			peerDone := make(chan error, 1)
			go func() {
				c, err := target.Accept()
				if err != nil {
					peerDone <- err
					return
				}
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				peerDone <- serve(c)
			}()
			relay, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer relay.Close()
			t.Setenv("TANDEMSEC_SCAN_GATE", relay.Addr().String())
			t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
			relayDone := make(chan error, 1)
			go func() {
				c, err := relay.Accept()
				if err != nil {
					relayDone <- err
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				reader := bufio.NewReader(c)
				line, err := reader.ReadBytes('\n')
				var header struct {
					Operation, Host, Token string
					Port                   int
				}
				if err != nil || json.Unmarshal(line, &header) != nil || header.Operation != "exploit" || header.Host != "127.0.0.1" || header.Port != target.Addr().(*net.TCPAddr).Port || header.Token != "0123456789abcdef0123456789abcdef" {
					relayDone <- fmt.Errorf("invalid relay handshake")
					return
				}
				upstream, err := net.DialTimeout("tcp", target.Addr().String(), time.Second)
				if err != nil {
					relayDone <- err
					return
				}
				defer upstream.Close()
				_, _ = fmt.Fprint(c, "{\"ok\":true}\n")
				copied := make(chan struct{})
				go func() { _, _ = io.Copy(upstream, reader); _ = upstream.Close(); close(copied) }()
				_, _ = io.Copy(c, upstream)
				_ = c.Close()
				<-copied
				relayDone <- nil
			}()
			host, portText, _ := net.SplitHostPort(target.Addr().String())
			port, _ := strconv.Atoi(portText)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ok, err := cracker.Try(ctx, host, port, cred, 2*time.Second)
			if !ok || err != nil {
				t.Errorf("%s login failed through relay: success=%v error=%v", service, ok, err)
			}
			for name, done := range map[string]<-chan error{"target": peerDone, "relay": relayDone} {
				select {
				case err := <-done:
					if err != nil {
						t.Errorf("%s: %v", name, err)
					}
				case <-time.After(4 * time.Second):
					t.Errorf("%s did not stop", name)
				}
			}
		})
	}
}
