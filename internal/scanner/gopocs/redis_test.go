package gopocs

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dddd-next/internal/types"
)

// The RESP fixture models Redis 6+ HELLO AUTH with a nopass default user:
// any supplied password is accepted, so a successful guess is not proof of auth.
func TestRedisEngineDistinguishesUnauthorizedFromWeakPassword(t *testing.T) {
	for _, tc := range []struct{ name, password string }{
		{"unauthorized", ""}, {"weak-password", "redis"}, {"wrong-password", "different"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, port := startRedisFixture(t, tc.password)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "redis.txt"), []byte("wrong\nredis\n"), 0600); err != nil {
				t.Fatal(err)
			}
			e := New(DefaultOptions(dir))
			var got []types.Finding
			for f := range e.Run(context.Background(), []Endpoint{{Host: host, Port: port, Service: "redis"}}) {
				got = append(got, f)
			}
			if tc.name == "wrong-password" {
				if len(got) != 0 {
					t.Fatalf("invalid credentials reported: %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want one finding, got %+v", got)
			}
			if tc.password == "" {
				if got[0].ID != "redis-unauthorized" || strings.Contains(got[0].Detail, "password=") {
					t.Fatalf("unauthorized access mislabeled: %+v", got[0])
				}
			} else if got[0].ID != "weak-credential-redis" || got[0].Detail != `password="redis"` {
				t.Fatalf("wrong credential result: %+v", got[0])
			}
		})
	}
}

func TestRedisCrackerRejectsPasswordOnNoAuthServer(t *testing.T) {
	host, port := startRedisFixture(t, "")
	ok, err := (redisCracker{}).Try(context.Background(), host, port, Credential{Pass: "redis"}, time.Second)
	if err != nil || ok {
		t.Fatalf("no-auth service verified a password: ok=%v, err=%v", ok, err)
	}
}

func startRedisFixture(t *testing.T, password string) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				authed := password == ""
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "*")))
					if err != nil {
						return
					}
					args := make([]string, n)
					for i := range args {
						line, err = r.ReadString('\n')
						if err != nil {
							return
						}
						size, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "$")))
						if err != nil || size < 0 || size > 65536 {
							return
						}
						b := make([]byte, size+2)
						if _, err = io.ReadFull(r, b); err != nil {
							return
						}
						args[i] = string(b[:size])
					}
					if len(args) == 0 {
						return
					}
					switch strings.ToLower(args[0]) {
					case "hello":
						if len(args) >= 5 && (password == "" || args[4] == password) {
							authed = true
						}
						if !authed {
							fmt.Fprint(c, "-NOAUTH Authentication required.\r\n")
						} else {
							fmt.Fprint(c, "%1\r\n+proto\r\n:3\r\n")
						}
					case "auth":
						if password == "" {
							fmt.Fprint(c, "-ERR AUTH <password> called without any password configured for the default user.\r\n")
						} else if args[len(args)-1] == password {
							authed = true
							fmt.Fprint(c, "+OK\r\n")
						} else {
							fmt.Fprint(c, "-WRONGPASS invalid username-password pair\r\n")
						}
					case "ping":
						if authed {
							fmt.Fprint(c, "+PONG\r\n")
						} else {
							fmt.Fprint(c, "-NOAUTH Authentication required.\r\n")
						}
					case "info":
						if authed {
							fmt.Fprint(c, "$21\r\nredis_version:7.0.0\r\n\r\n")
						} else {
							fmt.Fprint(c, "-NOAUTH Authentication required.\r\n")
						}
					default:
						fmt.Fprint(c, "+OK\r\n")
					}
				}
			}()
		}
	}()
	return "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
}
