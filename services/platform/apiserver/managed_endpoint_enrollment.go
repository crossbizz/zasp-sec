package apiserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

const managedEndpointAdminSQL = `SELECT zasp_authorization80.managed_endpoint_admin($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`
const managedEndpointAdminLimit = 88 << 10

type managedEndpointTrust struct {
	Provider string `json:"provider"`
	CA       []byte `json:"certificate_authority"`
	CRL      []byte `json:"revocation_list"`
	Fresh    bool   `json:"roster_fresh"`
}

type managedEndpointDeployment struct {
	Cohort         string `json:"cohort"`
	Provider       string `json:"provider"`
	ProviderTenant string `json:"provider_tenant"`
	ProviderGroup  string `json:"provider_group"`
	Sponsor        string `json:"sponsor_id"`
	CA             []byte `json:"certificate_authority"`
	CRL            []byte `json:"revocation_list"`
	PolicyKey      []byte `json:"policy_public_key"`
	MCPPolicyKey   []byte `json:"mcp_policy_public_key"`
}

type managedEndpointRoster struct {
	Devices []string `json:"device_ids"`
	CRL     []byte   `json:"revocation_list,omitempty"`
}

func managedEndpointRead(r *http.Request, limit int, target any) bool {
	if r.Body == nil || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	return err == nil && len(raw) <= limit && endpointprotocol.StrictPolicyJSON(raw, target)
}

func managedProofDigest(raw []byte) string {
	value := sha256.Sum256(raw)
	return hex.EncodeToString(value[:])
}

func managedClaimMAC(key []byte, domain string, parts ...string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(domain))
	for _, part := range parts {
		mac.Write([]byte{'|'})
		mac.Write([]byte(part))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func managedNonceMAC(key []byte, input endpointprotocol.ManagedEnrollmentRequest, identity, expiry, nonce string, trust managedEndpointTrust) string {
	return managedClaimMAC(key, "zasp-managed-endpoint-nonce-v1", input.GroupID, identity, base64.StdEncoding.EncodeToString(input.DeviceKey),
		managedProofDigest(input.CertificateChain[0]), input.CredentialDigest, strconv.FormatUint(input.PreviousGeneration, 10),
		managedProofDigest(trust.CA), managedProofDigest(trust.CRL), expiry, nonce)
}

func newManagedEndpointNonce(key []byte, input endpointprotocol.ManagedEnrollmentRequest, identity string, trust managedEndpointTrust, now time.Time) (endpointprotocol.ManagedEnrollmentChallenge, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return endpointprotocol.ManagedEnrollmentChallenge{}, err
	}
	expires := now.Truncate(time.Second).Add(2 * time.Minute)
	epoch := strconv.FormatInt(expires.Unix(), 10)
	random := hex.EncodeToString(nonce[:])
	return endpointprotocol.ManagedEnrollmentChallenge{Nonce: epoch + "." + random + "." + managedNonceMAC(key, input, identity, epoch, random, trust), ExpiresAt: expires}, nil
}

func checkManagedEndpointNonce(key []byte, input endpointprotocol.ManagedEnrollmentRequest, identity string, trust managedEndpointTrust, now time.Time) (int64, bool) {
	parts := strings.Split(input.Nonce, ".")
	if len(parts) != 3 || !endpointprotocol.Digest.MatchString(parts[1]) || !endpointprotocol.Digest.MatchString(parts[2]) {
		return 0, false
	}
	until, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || strconv.FormatInt(until, 10) != parts[0] || until <= now.Unix() || until > now.Unix()+120 {
		return 0, false
	}
	return until, hmac.Equal([]byte(parts[2]), []byte(managedNonceMAC(key, input, identity, parts[0], parts[1], trust)))
}

func (h *identityHTTPHandler) serveManagedEndpointBootstrap(w http.ResponseWriter, r *http.Request, op string, repository *PostgresRepository) {
	w.Header().Set("Cache-Control", "no-store")
	if len(h.managedEnrollmentKey) != 32 {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	challenge := op == "challengeManagedEndpointEnrollment"
	var input endpointprotocol.ManagedEnrollmentRequest
	if !managedEndpointRead(r, endpointprotocol.ManagedEnrollmentLimit, &input) || !endpointprotocol.ManagedGroupID(input.GroupID) || (input.Nonce == "") != challenge {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	d, err := repository.nativeIdentityDatabase()
	if err != nil {
		writeProductionError(w, r, err)
		return
	}
	var trust managedEndpointTrust
	raw, err := d.identityTransaction(r.Context(), identityManagedEndpointGroup, []any{input.GroupID}, func(payload json.RawMessage) error {
		if string(payload) == "null" || endpointprotocol.StrictPolicyJSON(payload, &trust) {
			return nil
		}
		return ErrRepositoryUnavailable
	})
	if err != nil {
		writeProductionError(w, r, err)
		return
	}
	if string(raw) == "null" || !trust.Fresh {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	now := h.now().UTC()
	identity, err := input.Verify(trust.Provider, trust.CA, now)
	if err != nil || !endpointprotocol.VerifyManagedRevocation(trust.CA, trust.CRL, input.CertificateChain[0], now) {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	serial, ok := endpointprotocol.ManagedCertificateSerialDigest(input.CertificateChain[0])
	if !ok {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	if challenge {
		grant, err := newManagedEndpointNonce(h.managedEnrollmentKey, input, identity, trust, now)
		if err != nil {
			writeProductionError(w, r, ErrRepositoryUnavailable)
			return
		}
		encoded, err := json.Marshal(grant)
		writeProductionResponse(w, r, http.StatusOK, encoded, err)
		return
	}
	until, ok := checkManagedEndpointNonce(h.managedEnrollmentKey, input, identity, trust, now)
	if !ok {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	publicKey := base64.StdEncoding.EncodeToString(input.DeviceKey)
	nonceHash := managedProofDigest([]byte(input.Nonce))
	caHash, crlHash := managedProofDigest(trust.CA), managedProofDigest(trust.CRL)
	mac := managedClaimMAC(h.managedEnrollmentKey, "zasp-managed-endpoint-claim-v1", input.GroupID, identity, serial, publicKey, input.CredentialDigest,
		strconv.FormatUint(input.PreviousGeneration, 10), nonceHash, strconv.FormatInt(until, 10), caHash, crlHash)
	var receipt endpointprotocol.ManagedEnrollment
	raw, err = d.identityTransaction(r.Context(), identityManagedEndpointClaim, []any{
		input.GroupID, identity, serial, publicKey, input.CredentialDigest, int64(input.PreviousGeneration), nonceHash, until, caHash, crlHash, mac,
	}, func(payload json.RawMessage) error {
		if string(payload) == `"conflict"` || string(payload) == `"forbidden"` ||
			endpointprotocol.StrictPolicyJSON(payload, &receipt) && receipt.Valid(now) && receipt.ExpiresAt.Before(now.Add(366*24*time.Hour)) {
			return nil
		}
		return ErrRepositoryUnavailable
	})
	if err != nil {
		writeProductionError(w, r, err)
		return
	}
	switch string(raw) {
	case `"conflict"`:
		writeWorkflowMutationError(w, r, ErrRepositoryConflict)
	case `"forbidden"`:
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
	default:
		writeProductionResponse(w, r, http.StatusOK, raw, nil)
	}
}

func (h *identityHTTPHandler) serveManagedEndpointAdmin(w http.ResponseWriter, r *http.Request, op RoutedOperation, repository *PostgresRepository) {
	w.Header().Set("Cache-Control", "no-store")
	i, ok := IdentityFromRequest(r)
	if !ok || i.CredentialKind != CredentialBrowserSession {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	if r.URL.RawQuery != "" {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	edit := op.OperationID != "listManagedEndpointDeployments"
	if edit && (!i.FreshAuthenticated || len(h.managedEnrollmentKey) != 32) {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	id, idem := op.PathParameters["id"], ""
	var revision int64
	var payload any = struct{}{}
	var inspect func(func(any) (json.RawMessage, error)) error
	switch op.OperationID {
	case "createManagedEndpointDeployment":
		keys := r.Header.Values("Idempotency-Key")
		if len(keys) != 1 || !validPublicIdempotency(keys[0]) {
			writeProductionError(w, r, ErrRepositoryOperation)
			return
		}
		var input managedEndpointDeployment
		now := h.now()
		if !managedEndpointRead(r, managedEndpointAdminLimit, &input) || !cohortLabel.MatchString(input.Cohort) ||
			(input.Provider != "jamf" && input.Provider != "intune") || !endpointprotocol.Label.MatchString(input.ProviderTenant) ||
			!endpointprotocol.Label.MatchString(input.ProviderGroup) || !validProductID(input.Sponsor) ||
			len(input.PolicyKey) != 32 || len(input.MCPPolicyKey) != 32 || hmac.Equal(input.PolicyKey, input.MCPPolicyKey) ||
			len(input.CA) > 8192 || len(input.CRL) > 32768 || !endpointprotocol.VerifyManagedRevocation(input.CA, input.CRL, nil, now) {
			writeProductionError(w, r, ErrRepositoryOperation)
			return
		}
		var err error
		id, err = newWorkflowProductID()
		if err != nil {
			writeProductionError(w, r, ErrRepositoryUnavailable)
			return
		}
		idem, payload = keys[0], input
	case "replaceManagedEndpointRoster":
		var valid bool
		idem, revision, valid = discoveryMutationHeaders(r, true)
		var input managedEndpointRoster
		if !valid || !validProductID(id) || !managedEndpointRead(r, managedEndpointAdminLimit, &input) ||
			input.Devices == nil || len(input.Devices) > 1000 || len(input.CRL) > 32768 {
			writeProductionError(w, r, ErrRepositoryOperation)
			return
		}
		seen := make(map[string]bool, len(input.Devices))
		for index, value := range input.Devices {
			value = strings.ToLower(value)
			if _, err := endpointprotocol.ManagedIdentityDigest("jamf", value); err != nil || seen[value] {
				writeProductionError(w, r, ErrRepositoryOperation)
				return
			}
			seen[value] = true
			input.Devices[index] = value
		}
		payload = input
		if len(input.CRL) > 0 {
			inspect = func(query func(any) (json.RawMessage, error)) error {
				raw, err := query(map[string]bool{"inspect": true})
				if err != nil {
					return err
				}
				if string(raw) == "null" {
					return ErrRepositoryNotFound
				}
				var trust struct {
					CA []byte `json:"certificate_authority"`
				}
				if !endpointprotocol.StrictPolicyJSON(raw, &trust) {
					return ErrRepositoryUnavailable
				}
				revoked, ok := endpointprotocol.ManagedRevocationDigests(trust.CA, input.CRL, h.now())
				if !ok {
					return ErrRepositoryOperation
				}
				payload = struct {
					managedEndpointRoster
					Revoked []string `json:"revoked_serial_digests"`
				}{input, revoked}
				return nil
			}
		}
	}
	query := func(payload any) (json.RawMessage, error) {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, ErrRepositoryOperation
		}
		return repository.database.QueryJSON(r.Context(), managedEndpointAdminSQL, i.Scope.OrganizationID().String(), i.Scope.WorkspaceID().String(),
			i.Scope.EnvironmentID().String(), i.PrincipalID.String(), op.OperationID, id, idem, revision, string(body))
	}
	if inspect != nil {
		if err := inspect(query); err != nil {
			writeProductionError(w, r, err)
			return
		}
	}
	raw, err := query(payload)
	if err != nil {
		writeProductionError(w, r, err)
		return
	}
	switch string(raw) {
	case "null", "":
		err = ErrRepositoryNotFound
	case `"conflict"`:
		err = ErrRepositoryConflict
	case `"forbidden"`:
		err = ErrRepositoryAuthorization
	case `"capacity"`:
		err = ErrRepositoryUnavailable
	}
	if err == nil && edit {
		var response map[string]json.RawMessage
		var audit string
		var version int64
		if json.Unmarshal(raw, &response) != nil || json.Unmarshal(response["audit_id"], &audit) != nil || !validProductID(audit) ||
			json.Unmarshal(response["roster_version"], &version) != nil || version < 0 {
			err = ErrRepositoryUnavailable
		} else {
			w.Header().Set("X-Audit-ID", audit)
			w.Header().Set("ETag", strconv.Quote(strconv.FormatInt(version, 10)))
			delete(response, "audit_id")
			raw, err = json.Marshal(response)
		}
	}
	if err != nil {
		writeWorkflowMutationError(w, r, err)
		return
	}
	writeProductionResponse(w, r, http.StatusOK, raw, nil)
}

func init() {
	productStatementRules[managedEndpointAdminSQL] = productStatementRule{
		operations: []string{"listManagedEndpointDeployments", "createManagedEndpointDeployment", "replaceManagedEndpointRoster"},
		arguments:  9, scope: 1, actor: 4, browserOnly: true,
		check: func(g RequestAuthorization, args []any) bool {
			operation, operationOK := args[4].(string)
			id, idOK := args[5].(string)
			return operationOK && idOK && operation == g.OperationID &&
				(operation != "replaceManagedEndpointRoster" || g.PathParameters["id"] == id) &&
				authorizationNativeTargetAllowed(g, "environment", g.Identity.Scope.EnvironmentID().String()) &&
				(!requiresFreshAuthentication(operation) || g.Identity.FreshAuthenticated)
		},
	}
}
