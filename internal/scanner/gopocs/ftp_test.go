package gopocs

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dddd-next/internal/types"
)

func TestFTPLoginStopsOnTimeoutOrCancellation(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("canceled=%v", canceled), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			accepted, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				close(accepted)
				<-release // Do not send a banner: exercise the protocol read deadline.
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			timeout := 50 * time.Millisecond
			if canceled {
				timeout = 10 * time.Second
			}
			go func() {
				_, err := (ftpCracker{}).Try(ctx, "127.0.0.1", listener.Addr().(*net.TCPAddr).Port, Credential{}, timeout)
				done <- err
			}()
			if canceled {
				<-accepted
				cancel()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("silent FTP server returned no error")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("FTP handshake ignored timeout/cancellation")
			}
		})
	}
}

func TestAnonymousFTPPasswordIsNotReportedAsCredential(t *testing.T) {
	engine := New(DefaultOptions(""))
	finding := engine.toFinding(job{service: "ftp", ep: Endpoint{Host: "127.0.0.1", Port: 21}}, Credential{User: "anonymous", Pass: "operator@example.invalid"})
	if finding.ID != "ftp-anonymous" || strings.Contains(finding.Detail, "password=") {
		t.Fatalf("anonymous login labeled as credential: %+v", finding)
	}
}

func TestFTPEngineDistinguishesAnonymousFromWeakPassword(t *testing.T) {
	for _, anonymous := range []bool{true, false} {
		t.Run(fmt.Sprintf("anonymous=%v", anonymous), func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var regularLogins atomic.Int32
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						conn.SetDeadline(time.Now().Add(5 * time.Second))
						fmt.Fprint(conn, "220 Local FTP fixture\r\n")
						reader := bufio.NewScanner(conn)
						user := ""
						for reader.Scan() {
							command, arg, _ := strings.Cut(reader.Text(), " ")
							switch strings.ToUpper(command) {
							case "USER":
								user = arg
								fmt.Fprint(conn, "331 Password required\r\n")
							case "PASS":
								if user != "anonymous" {
									regularLogins.Add(1)
								}
								if (anonymous && (user == "anonymous" || user == "ftp")) || (user == "admin" && arg == "secret") {
									fmt.Fprint(conn, "230 Logged in\r\n")
								} else {
									fmt.Fprint(conn, "530 Login incorrect\r\n")
								}
							case "FEAT":
								fmt.Fprint(conn, "211 No extra features\r\n")
							case "TYPE":
								fmt.Fprint(conn, "200 Binary mode\r\n")
							case "QUIT":
								fmt.Fprint(conn, "221 Goodbye\r\n")
								return
							default:
								fmt.Fprint(conn, "200 OK\r\n")
							}
						}
					}()
				}
			}()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "ftp.txt"), []byte("ftp : \nanonymous : anonymous\nadmin : secret\n"), 0600); err != nil {
				t.Fatal(err)
			}
			e := New(DefaultOptions(dir))
			var findings []types.Finding
			for f := range e.Run(context.Background(), []Endpoint{{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Service: "ftp"}}) {
				findings = append(findings, f)
			}
			if len(findings) != 1 {
				t.Fatalf("findings = %+v", findings)
			}
			if anonymous {
				if findings[0].ID != "ftp-anonymous" || strings.Contains(findings[0].Detail, "password=") || regularLogins.Load() != 0 {
					t.Fatalf("anonymous access mislabeled or brute-forced: %+v", findings[0])
				}
			} else if findings[0].ID != "weak-credential-ftp" || findings[0].Detail != `username="admin" password="secret"` {
				t.Fatalf("weak credential = %+v", findings[0])
			}
		})
	}
}
