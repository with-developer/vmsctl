package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Scopes of a credential.
const (
	ScopeIngest = "ingest" // may submit scan results
	ScopeAPI    = "api"    // may read
	// ScopeOperator may read and ask a host's agent for a scan (ADR 0014, ADR 0015).
	ScopeOperator = "operator"
	// ScopeAdmin may do what an operator may, make and revoke the server's waivers (ADR 0023), and delete the results of a profile that a
	// host is not scanned with any more (ADR 0028). Tokens, hosts and pruning stay on the command line of the server's machine.
	ScopeAdmin = "admin"
)

var scopePrefix = map[string]string{ScopeIngest: "hlt_ing_", ScopeAPI: "hlt_api_", ScopeOperator: "hlt_opr_", ScopeAdmin: "hlt_adm_"}

// Credential is a token known to the server. Only its hash is stored.
type Credential struct {
	ID          int64
	Scope       string
	Name        string
	Prefix      string
	BoundName   string // the host name it may speak for; "" for any host
	BoundHostID string // pinned at its first use
	PubKey      string // the public key (base64) results sent with this token must be signed with; "" for any
	CreatedAt   string
	LastUsedAt  string
	ExpiresAt   string
	RevokedAt   string
}

// ErrUnauthorized means the token is unknown, revoked, expired or of the wrong scope.
var ErrUnauthorized = errors.New("unauthorized")

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateCredential makes a token and returns it: it is the only time it can be seen.
// boundName "" lets the token speak for any host (an explicit opt-in).
func (s *Store) CreateCredential(ctx context.Context, scope, name, boundName string, expires time.Duration, opts ...CredentialOption) (token string, id int64, err error) {
	var co credentialOptions
	for _, o := range opts {
		o(&co)
	}
	prefix, ok := scopePrefix[scope]
	if !ok {
		return "", 0, fmt.Errorf("unknown scope %q", scope)
	}
	if strings.TrimSpace(name) == "" {
		return "", 0, errors.New("a token needs a name")
	}
	var secret [32]byte // 256 bits
	if _, err := rand.Read(secret[:]); err != nil {
		return "", 0, err
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(secret[:])
	var expiresAt any
	if expires > 0 {
		expiresAt = s.now().UTC().Add(expires).Format(time.RFC3339)
	}
	var bound any
	if boundName != "" {
		if err := checkBoundName(scope, boundName); err != nil {
			return "", 0, err
		}
		bound = boundName
	}
	// The token and its audit row are one transaction: no credential exists without its record.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = tx.Rollback() }()
	at := s.stamp()
	r, err := tx.ExecContext(ctx,
		`INSERT INTO credentials (kind, scope, name, prefix, hash, bound_name, created_at, expires_at, pubkey) VALUES ('token', ?, ?, ?, ?, ?, ?, ?, ?)`,
		scope, name, token[:len(prefix)+4], hashToken(token), bound, at, expiresAt, co.pubkey)
	if err != nil {
		return "", 0, err
	}
	id, err = r.LastInsertId()
	if err != nil {
		return "", 0, err
	}
	if err := appendAudit(ctx, tx, at, id, "cli", "token-created", fmt.Sprintf("%s token %q for %s", scope, truncate(name, 100), orAny(boundName))); err != nil {
		return "", 0, err
	}
	if err := commit(ctx, tx); err != nil {
		return "", 0, err
	}
	return token, id, nil
}

func orAny(name string) string {
	if name == "" {
		return "any host"
	}
	return "host " + name
}

// CredentialOption adds to a new credential.
type CredentialOption func(*credentialOptions)

type credentialOptions struct{ pubkey string }

// WithKey binds an ingest token to a public key (base64): its results must be signed with it, and a
// host is never registered with another key through this token.
func WithKey(pub string) CredentialOption { return func(o *credentialOptions) { o.pubkey = pub } }

// Authenticate finds the credential a token belongs to and records its use.
func (s *Store) Authenticate(ctx context.Context, token, scope string) (*Credential, error) {
	if len(token) > 128 || !hasScopePrefix(token, scope) {
		return nil, ErrUnauthorized
	}
	var c Credential
	var bound, boundID, last, expires, revoked sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT id, scope, name, prefix, bound_name, bound_host_id, created_at, last_used_at, expires_at, revoked_at, pubkey FROM credentials WHERE hash = ?`,
		hashToken(token)).Scan(&c.ID, &c.Scope, &c.Name, &c.Prefix, &bound, &boundID, &c.CreatedAt, &last, &expires, &revoked, &c.PubKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	c.BoundName, c.BoundHostID, c.LastUsedAt, c.ExpiresAt, c.RevokedAt = bound.String, boundID.String, last.String, expires.String, revoked.String
	if !s.usable(&c, scope) {
		return nil, ErrUnauthorized
	}
	if err := s.touch(ctx, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// scopeCovers reports whether a credential of scope have may be used where scope want is asked for. This is the one place that says
// what a scope may do: an operator may also read, and an admin may also read and ask for scans. Nothing but an ingest token sends
// results.
func scopeCovers(have, want string) bool {
	switch want {
	case ScopeAPI:
		return have == ScopeAPI || have == ScopeOperator || have == ScopeAdmin
	case ScopeOperator:
		return have == ScopeOperator || have == ScopeAdmin
	case ScopeIngest, ScopeAdmin:
		return have == want
	}
	return false
}

// hasScopePrefix reports whether a token has the prefix of a scope that covers want.
func hasScopePrefix(token, want string) bool {
	for scope, prefix := range scopePrefix {
		if scopeCovers(scope, want) && strings.HasPrefix(token, prefix) {
			return true
		}
	}
	return false
}

// usable is the one place that decides whether a credential may be used now: its scope, that it
// is not revoked and that it has not expired. A token and a session opened with it both ask.
func (s *Store) usable(c *Credential, scope string) bool {
	if !scopeCovers(c.Scope, scope) || c.RevokedAt != "" {
		return false
	}
	if c.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, c.ExpiresAt); err != nil || !s.now().Before(t) {
			return false
		}
	}
	return true
}

// touch records that a credential was used. That is a write: once a minute is enough for "last
// used", and a read does not wait for the database's writer on every request.
func (s *Store) touch(ctx context.Context, c *Credential) error {
	if last, err := time.Parse(stampLayout, c.LastUsedAt); err == nil && s.now().Sub(last) <= time.Minute {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE credentials SET last_used_at = ? WHERE id = ?`, s.stamp(), c.ID)
	return err
}

// ListCredentials returns every credential, newest first. Hashes are never returned.
func (s *Store) ListCredentials(ctx context.Context) ([]Credential, error) {
	rs, err := s.db.QueryContext(ctx,
		`SELECT id, scope, name, prefix, bound_name, bound_host_id, created_at, last_used_at, expires_at, revoked_at, pubkey FROM credentials ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Credential
	for rs.Next() {
		var c Credential
		var bound, boundID, last, expires, revoked sql.NullString
		if err := rs.Scan(&c.ID, &c.Scope, &c.Name, &c.Prefix, &bound, &boundID, &c.CreatedAt, &last, &expires, &revoked, &c.PubKey); err != nil {
			return nil, err
		}
		c.BoundName, c.BoundHostID, c.LastUsedAt, c.ExpiresAt, c.RevokedAt = bound.String, boundID.String, last.String, expires.String, revoked.String
		out = append(out, c)
	}
	return out, rs.Err()
}

// RevokeCredential revokes a token. It reports whether there was one to revoke.
func (s *Store) RevokeCredential(ctx context.Context, id int64) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	at := s.stamp()
	r, err := tx.ExecContext(ctx, `UPDATE credentials SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, at, id)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	if err := appendAudit(ctx, tx, at, id, "cli", "token-revoked", fmt.Sprintf("token %d", id)); err != nil {
		return false, err
	}
	return true, commit(ctx, tx)
}

// checkBoundName allows what an ingest token may be bound to: one name, or the names that start with a prefix
// ("ghcr.io/acme/*", for the CI of an organization that pushes many images). A prefix ends with "/*" after an owner, so it
// stops at a path boundary ("ghcr.io/acme*" would take ghcr.io/acme-evil too): "*" alone is --any-host, a choice of its own.
func checkBoundName(scope, name string) error {
	if scope == ScopeAdmin { // it would look limited to that host, and is not
		return errors.New("an admin token is for the whole fleet: it cannot be bound to a host")
	}
	if !strings.Contains(name, "*") {
		return nil
	}
	prefix, ok := strings.CutSuffix(name, "*")
	switch {
	case scope != ScopeIngest:
		return errors.New("only an ingest token is bound to a host or a prefix")
	case !ok || strings.Contains(prefix, "*"):
		return errors.New("a prefix has one *, at the end: ghcr.io/acme/*")
	case len(prefix) < 3 || !strings.HasSuffix(prefix, "/"):
		return errors.New("a prefix ends with /* after an owner: ghcr.io/acme/* (use --any-host to speak for every name)")
	}
	return nil
}

// boundMatches reports whether a token bound to bound may speak for name: the name itself, or any name under a prefix.
func boundMatches(bound, name string) bool {
	if prefix, ok := strings.CutSuffix(bound, "*"); ok {
		return strings.HasPrefix(name, prefix)
	}
	return bound == name
}
