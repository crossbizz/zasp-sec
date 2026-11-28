package apiserver

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const importFrameworkEditionSQL = `SELECT zasp_authorization80.import_framework_edition($1,$2,$3,$4,$5::jsonb,$6)`

var customFrameworkKeyPattern = regexp.MustCompile(`^custom_[a-z][a-z0-9_]{0,39}$`)
var customFrameworkIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

type customFrameworkControl struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

type customFrameworkPack struct {
	Key       string                   `json:"key"`
	Name      string                   `json:"name"`
	Edition   string                   `json:"edition"`
	SourceURL string                   `json:"source_url"`
	License   string                   `json:"license"`
	Controls  []customFrameworkControl `json:"controls"`
}

func validCustomFrameworkKey(s string) bool { return customFrameworkKeyPattern.MatchString(s) }
func validCustomFrameworkID(s string) bool  { return customFrameworkIDPattern.MatchString(s) }

func validCustomFrameworkText(s string, maximum int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maximum &&
		s == strings.TrimSpace(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) == -1
}

func validCustomFrameworkURL(s string) bool {
	if len(s) > 2048 || !validCustomFrameworkText(s, 2048) || strings.ContainsAny(s, " \\") {
		return false
	}
	u, err := url.ParseRequestURI(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return false
	}
	if port := u.Port(); port != "" {
		_, err = strconv.ParseUint(port, 10, 16)
	}
	return err == nil
}

func (p customFrameworkPack) valid() bool {
	if !validCustomFrameworkKey(p.Key) || !validCustomFrameworkID(p.Edition) ||
		!validCustomFrameworkText(p.Name, 120) || !validCustomFrameworkText(p.License, 160) ||
		!validCustomFrameworkURL(p.SourceURL) || len(p.Controls) < 1 || len(p.Controls) > 1000 {
		return false
	}
	ids := make(map[string]bool, len(p.Controls))
	for _, c := range p.Controls {
		if !validCustomFrameworkID(c.ID) || !validCustomFrameworkText(c.Title, 240) || ids[c.ID] {
			return false
		}
		ids[c.ID] = true
	}
	return true
}

// Require unique, exactly spelled fields at both levels. JSONB would otherwise
// discard earlier duplicates before the immutable edition is hashed.
func decodeCustomFramework(raw []byte) (customFrameworkPack, bool) {
	var p customFrameworkPack
	if !utf8.Valid(raw) {
		return p, false
	}
	fields, ok := complianceClosedObject(raw, nil, "key", "name", "edition", "source_url", "license", "controls")
	if !ok {
		return p, false
	}
	var controls []json.RawMessage
	if json.Unmarshal(fields["controls"], &controls) != nil || len(controls) < 1 || len(controls) > 1000 {
		return p, false
	}
	for _, control := range controls {
		if _, ok := complianceClosedObject(control, nil, "id", "title"); !ok {
			return p, false
		}
	}
	if json.Unmarshal(raw, &p) != nil || !p.valid() {
		return p, false
	}
	slices.SortFunc(p.Controls, func(a, b customFrameworkControl) int { return cmp.Compare(a.ID, b.ID) })
	return p, true
}

func init() {
	productStatementRules[importFrameworkEditionSQL] = productStatementRule{
		operations: []string{"importComplianceEdition"}, arguments: 6, scope: 1, actor: 4, browserOnly: true, fresh: true,
		check: func(g RequestAuthorization, args []any) bool {
			body, isText := args[4].(string)
			audit, hasAudit := args[5].(string)
			return authorizationNativeTargetAllowed(g, "organization_identity", g.Identity.Scope.OrganizationID().String()) &&
				isText && body != "" && hasAudit && validProductID(audit)
		},
	}
}

func (h *complianceHTTPHandler) importFrameworkEdition(w http.ResponseWriter, r *http.Request, i RequestIdentity) {
	ctx := r.Context()
	g, ok := requestAuthorizationFromContext(ctx)
	if !ok || g.OperationID != "importComplianceEdition" || !i.FreshAuthenticated ||
		!currentRequestHasPermission(ctx, i, "manage_identity") ||
		!authorizationNativeTargetAllowed(g, "organization_identity", i.Scope.OrganizationID().String()) {
		writeComplianceError(w, r, ErrComplianceForbidden)
		return
	}
	raw, err := boundedComplianceRequestBody(r, complianceImportBodyLimit)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeProductionStatusError(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "Framework file exceeds 512 KiB", false)
		} else {
			writeComplianceError(w, r, err)
		}
		return
	}
	p, ok := decodeCustomFramework(raw)
	if !ok {
		writeProductionStatusError(w, r, http.StatusBadRequest, "invalid_request", "Invalid framework file. Check the required fields, limits and unique control IDs.", false)
		return
	}
	if !customFrameworkExportFits(p) {
		writeProductionStatusError(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "Framework metadata exceeds the evidence export size limit", false)
		return
	}
	auditID, err := newWorkflowProductID()
	if err != nil {
		writeComplianceError(w, r, ErrRepositoryUnavailable)
		return
	}
	canonical, _ := json.Marshal(p)
	rawResult, err := h.source.database.QueryJSON(ctx, importFrameworkEditionSQL,
		i.Scope.OrganizationID().String(), i.Scope.WorkspaceID().String(), i.Scope.EnvironmentID().String(),
		i.PrincipalID.String(), string(canonical), auditID)
	if err != nil {
		writeComplianceError(w, r, complianceExportError(err))
		return
	}
	if state, ok := complianceClosedObject(rawResult, nil, "_mutation_state"); ok {
		var reason string
		_ = json.Unmarshal(state["_mutation_state"], &reason)
		switch reason {
		case "conflict":
			writeProductionStatusError(w, r, http.StatusConflict, "operation_conflict", "This edition already exists with different contents", false)
		case "quota_exceeded":
			writeProductionStatusError(w, r, http.StatusTooManyRequests, "capacity_exhausted", "Organization framework edition limit reached", false)
		default:
			writeComplianceError(w, r, ErrRepositoryUnavailable)
		}
		return
	}
	var result struct {
		coverageEdition
		Created *bool `json:"created"`
	}
	if decodeStrictDiscovery(rawResult, &result) != nil || result.Created == nil ||
		result.Framework != p.Key || result.Edition != p.Edition || result.Name != p.Name ||
		result.Total != len(p.Controls) || !addonDigest.MatchString(result.Digest) {
		writeComplianceError(w, r, ErrRepositoryUnavailable)
		return
	}
	status := http.StatusOK
	if *result.Created {
		status = http.StatusCreated
	}
	writeJSONValue(w, r, status, result.coverageEdition, nil)
}
