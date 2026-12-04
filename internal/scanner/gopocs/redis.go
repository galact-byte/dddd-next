package gopocs

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"dddd-next/internal/netguard"
	"dddd-next/internal/types"

	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
)

type redisCracker struct{}

func (redisCracker) Service() string { return "redis" }

func (redisCracker) Try(ctx context.Context, host string, port int, cred Credential, timeout time.Duration) (bool, error) {
	ctx2, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	opts := &redis.Options{
		Addr:         net.JoinHostPort(host, strconv.Itoa(port)),
		Username:     cred.User, // empty for classic password-only redis
		Password:     cred.Pass,
		DialTimeout:  timeout,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
		MaxRetries:   -1,
	}
	configureRedisRelay(ctx2, opts)
	rdb := redis.NewClient(opts)
	defer rdb.Close()

	// HELLO AUTH alone accepts arbitrary passwords for Redis 6+ nopass users.
	// Explicit AUTH detects the default user having no password configured.
	var authErr error
	if cred.User == "" {
		authErr = rdb.Do(ctx2, "AUTH", cred.Pass).Err()
	} else {
		authErr = rdb.Do(ctx2, "AUTH", cred.User, cred.Pass).Err()
	}
	if authErr != nil {
		if isRedisAuthFailure(authErr) {
			return false, nil
		}
		return false, authErr
	}
	if err := rdb.Ping(ctx2).Err(); err != nil {
		if isRedisAuthFailure(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func configureRedisRelay(ctx context.Context, opts *redis.Options) {
	if !netguard.Enabled() {
		return
	}
	// Maintenance discovery resolves DNS before Dialer. Leave resolution and
	// endpoint selection to the authorization relay for both login and INFO.
	opts.MaintNotificationsConfig = &maintnotifications.Config{Mode: maintnotifications.ModeDisabled}
	opts.Dialer = func(_ context.Context, network, address string) (net.Conn, error) {
		// Pool retries may outlive the command; the scan context is authoritative.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return (netguard.Dialer{Operation: "exploit"}).DialContext(ctx, network, address)
	}
}

// probeRedis verifies useful access without credentials before trying passwords.
// Redis 6+ nopass users accept arbitrary HELLO AUTH passwords; a successful
// password attempt alone therefore cannot distinguish weak auth from no auth.
func probeRedis(ctx context.Context, host string, port int, timeout time.Duration) (*types.Finding, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	opts := &redis.Options{
		Addr:        net.JoinHostPort(host, strconv.Itoa(port)),
		DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout,
		MaxRetries: -1, DisableIdentity: true,
	}
	configureRedisRelay(ctx, opts)
	rdb := redis.NewClient(opts)
	defer rdb.Close()
	info, err := rdb.Info(ctx, "server").Result()
	if err != nil {
		if isRedisAuthFailure(err) {
			return nil, nil
		}
		return nil, err
	}
	if !strings.Contains(info, "redis_version:") {
		return nil, nil
	}
	return &types.Finding{
		ID: "redis-unauthorized", Name: "Redis Unauthorized Access",
		Severity:    types.SeverityHigh,
		Target:      net.JoinHostPort(host, strconv.Itoa(port)),
		Description: "Redis INFO is accessible without authentication",
		Detail:      "未授权访问（无需用户名和密码）",
		Tags:        []string{"redis", "unauthorized"}, DiscoveredAt: time.Now(),
	}, nil
}

// isRedisAuthFailure matches authentication rejections, including legacy AUTH
// against a server that has no password configured.
func isRedisAuthFailure(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "WRONGPASS") ||
		strings.Contains(msg, "invalid username-password") ||
		strings.Contains(msg, "invalid password") ||
		strings.Contains(msg, "NOAUTH") ||
		strings.Contains(msg, "without any password") ||
		strings.Contains(msg, "without a password") ||
		strings.Contains(msg, "no password is set")
}
