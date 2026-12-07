// Command endpoint-mcp-issuer publishes one managed cohort's reserved policy
// snapshots using a separately authorized Ed25519 Transit key.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
	"github.com/zasp-ai/zasp-sec/services/platform/openbaoclient"
	"github.com/zasp-ai/zasp-sec/services/platform/recovery/transit"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimepostgres"
)

const (
	issuerRole = "zasp_svc_endpoint_mcp_issuer"
	claimSQL   = `SELECT zasp_authorization80.mcp_policy_claim($1,$2,$3,$4,$5,$6)`
	finishSQL  = `SELECT zasp_authorization80.mcp_policy_complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb)`
)

var (
	cohortPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	errInvalidSnapshot = errors.New("MCP policy snapshot rejected")
	errUnavailable     = errors.New("MCP policy issuer unavailable")
)

type issuerScope struct{ Organization, Workspace, Environment, Cohort string }

type policyJob struct {
	Binding        endpointprotocol.Binding       `json:"binding"`
	Cohort         string                         `json:"cohort"`
	Revision       uint64                         `json:"revision"`
	IntentRevision uint64                         `json:"intent_revision"`
	IssuedAt       time.Time                      `json:"issued_at"`
	Rules          []endpointprotocol.MCPSelector `json:"rules"`
}

type policySigner interface {
	Sign(context.Context, []byte) ([]byte, error)
}

func issuePolicy(ctx context.Context, scope issuerScope, job policyJob, public ed25519.PublicKey, signer policySigner) (endpointprotocol.Signed, error) {
	b := job.Binding
	issued := job.IssuedAt.UTC()
	if (issuerScope{b.Organization, b.Workspace, b.Environment, job.Cohort}) != scope ||
		!endpointprotocol.Label.MatchString(b.Device) || b.Generation == 0 || b.Generation > 1<<53 ||
		job.Revision == 0 || job.Revision > 1<<53 || job.IntentRevision == 0 || job.IntentRevision > 1000000 ||
		issued.IsZero() || job.Rules == nil || len(job.Rules) > 32 {
		return endpointprotocol.Signed{}, errInvalidSnapshot
	}
	seen := make(map[[3]string]struct{}, len(job.Rules))
	for _, rule := range job.Rules {
		selector := [3]string{rule.Client, rule.Adapter, rule.Tool}
		if _, duplicate := seen[selector]; duplicate || !rule.Valid() {
			return endpointprotocol.Signed{}, errInvalidSnapshot
		}
		seen[selector] = struct{}{}
	}
	policy := endpointprotocol.MCPPolicy{Audience: endpointprotocol.MCPPolicyAudience, Binding: b, Revision: job.Revision, IntentRevision: job.IntentRevision,
		IssuedAt: issued, ExpiresAt: issued.Add(24 * time.Hour), Rules: job.Rules}
	payload, err := json.Marshal(policy)
	if err != nil || len(payload) > 32<<10 || base64.StdEncoding.EncodedLen(len(payload))+base64.StdEncoding.EncodedLen(ed25519.SignatureSize)+29 > 48<<10 {
		return endpointprotocol.Signed{}, errInvalidSnapshot
	}
	signature, err := signer.Sign(ctx, payload)
	if err != nil {
		return endpointprotocol.Signed{}, errUnavailable
	}
	signed := endpointprotocol.Signed{Payload: payload, Signature: signature}
	if _, ok := signed.MCPPolicyFor(public, b, issued); !ok {
		return endpointprotocol.Signed{}, errUnavailable
	}
	return signed, nil
}

type issuer struct {
	scope  issuerScope
	pool   *pgxpool.Pool
	public ed25519.PublicKey
	signer policySigner
}

func (i issuer) runOne(ctx context.Context) (bool, error) {
	o, w, e, c := i.scope.Organization, i.scope.Workspace, i.scope.Environment, i.scope.Cohort
	public := base64.StdEncoding.EncodeToString(i.public)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false, errUnavailable
	}
	lease := hex.EncodeToString(nonce[:])
	var raw []byte
	// QueryRow completes the claim statement and commits its lease before the
	// signer is contacted. No database locks span the external dependency.
	if err := i.pool.QueryRow(ctx, claimSQL, o, w, e, c, public, lease).Scan(&raw); err != nil {
		return false, errUnavailable
	}
	if string(raw) == "null" {
		return false, nil
	}
	var job policyJob
	if !endpointprotocol.StrictPolicyJSON(raw, &job) {
		return false, errInvalidSnapshot
	}
	signCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	signed, failure := issuePolicy(signCtx, i.scope, job, i.public, i.signer)
	cancel()
	result, envelope := "signed", []byte("null")
	switch {
	case errors.Is(failure, errInvalidSnapshot):
		result = "invalid_snapshot"
	case failure != nil:
		result = "signer_unavailable"
	default:
		envelope, _ = json.Marshal(signed)
	}
	var status string
	if err := i.pool.QueryRow(ctx, finishSQL, o, w, e, c, job.Binding.Device, int64(job.Binding.Generation), int64(job.Revision), public, lease, result, string(envelope)).Scan(&status); err != nil {
		return false, errUnavailable
	}
	switch status {
	case "issued", "superseded", "lease_lost":
		return true, nil
	case "retry":
		return true, errUnavailable
	case "failed":
		return true, errInvalidSnapshot
	default:
		return false, errUnavailable
	}
}

func fromEnvironment(ctx context.Context, getenv func(string) string) (issuer, func(), error) {
	scope := issuerScope{getenv("ZASP_ENDPOINT_MCP_ISSUER_ORGANIZATION"), getenv("ZASP_ENDPOINT_MCP_ISSUER_WORKSPACE"), getenv("ZASP_ENDPOINT_MCP_ISSUER_ENVIRONMENT"), getenv("ZASP_ENDPOINT_MCP_ISSUER_COHORT")}
	configurationError := errors.New("MCP policy issuer configuration rejected")
	for _, id := range []string{scope.Organization, scope.Workspace, scope.Environment} {
		if _, err := domain.ParseProductID(id); err != nil {
			return issuer{}, nil, configurationError
		}
	}
	key := getenv("ZASP_ENDPOINT_MCP_TRANSIT_KEY")
	encoded := getenv("ZASP_ENDPOINT_MCP_ISSUER_PUBLIC_KEY")
	public, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if !cohortPattern.MatchString(scope.Cohort) || !transit.ValidKey(key) || err != nil || len(public) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(public) != encoded {
		return issuer{}, nil, configurationError
	}
	version := int64(1)
	if value := getenv("ZASP_ENDPOINT_MCP_TRANSIT_VERSION"); value != "" {
		version, err = strconv.ParseInt(value, 10, 32)
		if err != nil || version < 1 || strconv.FormatInt(version, 10) != value {
			return issuer{}, nil, configurationError
		}
	}
	dsn := getenv("ZASP_ENDPOINT_MCP_ISSUER_DSN")
	if dsn == "" {
		return issuer{}, nil, configurationError
	}
	config, err := runtimepostgres.ParsePoolConfig(dsn)
	if err != nil {
		return issuer{}, nil, configurationError
	}
	config.MaxConns = 2
	config.MinConns = 0
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return issuer{}, nil, configurationError
	}
	var current, session string
	if err := pool.QueryRow(ctx, `SELECT current_user::text,session_user::text`).Scan(&current, &session); err != nil || current != issuerRole || session != issuerRole {
		pool.Close()
		return issuer{}, nil, configurationError
	}
	client, err := openbaoclient.New(openbaoclient.FromEnvironment(getenv), 8*time.Second)
	if err != nil {
		pool.Close()
		return issuer{}, nil, configurationError
	}
	signer, err := transit.NewEd25519(client, key, int32(version), public)
	if err != nil {
		pool.Close()
		client.CloseIdleConnections()
		return issuer{}, nil, configurationError
	}
	return issuer{scope, pool, public, signer}, func() { client.CloseIdleConnections(); pool.Close() }, nil
}

func main() {
	once := flag.Bool("once", false, "process one available signing job and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected issuer arguments")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	worker, closeIssuer, err := fromEnvironment(startupCtx, os.Getenv)
	cancel()
	if err != nil {
		log.Fatal(err)
	}
	defer closeIssuer()
	for ctx.Err() == nil {
		cycle, cancel := context.WithTimeout(ctx, 30*time.Second)
		more, err := worker.runOne(cycle)
		cancel()
		if err != nil {
			log.Print(err)
		}
		if *once {
			if err != nil {
				closeIssuer()
				os.Exit(1)
			}
			return
		}
		if more && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}
