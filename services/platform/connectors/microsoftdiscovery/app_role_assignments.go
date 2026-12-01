package microsoftdiscovery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/internal/providercollection"
)

var assignmentIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

type appRoleAssignment struct {
	ID          string `json:"id"`
	PrincipalID string `json:"principalId"`
	ResourceID  string `json:"resourceId"`
	AppRoleID   string `json:"appRoleId"`
}

// Graph's list is eventually consistent. Even a successful final page only
// supplies an eventual observation, so one missing item cannot verify removal.
func (api *MicrosoftCollectionAPI) assignments(ctx context.Context, token []byte, principal, path string, limit int) ([]appRoleAssignment, string) {
	var assignments []appRoleAssignment
	seenTokens, seenRoles := map[string]bool{}, map[string]bool{}
	continuation := ""
	for page := 0; page < 20; page++ {
		remaining := limit - len(assignments)
		if remaining < 1 {
			return assignments, "partial"
		}
		size := min(100, remaining)
		query := url.Values{"$select": {"id,principalId,resourceId,appRoleId"}, "$top": {strconv.Itoa(size)}}
		if continuation != "" {
			query.Set("$skiptoken", continuation)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+microsoftGraphHost+path+"?"+query.Encode(), nil)
		if err != nil {
			return assignments, "partial"
		}
		request.Header.Set("Authorization", "Bearer "+string(token))
		request.Header.Set("Accept", "application/json")
		response, err := doMicrosoftCollectionRequest(api.client, request)
		if err != nil || response == nil {
			closeMicrosoftCollectionResponse(response)
			return assignments, "partial"
		}
		if response.StatusCode != http.StatusOK {
			closeMicrosoftCollectionResponse(response)
			if page == 0 && response.StatusCode == http.StatusForbidden {
				return assignments, "denied"
			}
			return assignments, "partial"
		}
		body, ok := readMicrosoftCollectionBody(response.Body, microsoftMaximumResponseBytes)
		closeMicrosoftCollectionResponse(response)
		var document struct {
			Rows *[]appRoleAssignment `json:"value"`
			Next string               `json:"@odata.nextLink"`
		}
		if !ok || !decodeMicrosoftCollectionResponse(body, &document) || document.Rows == nil || len(*document.Rows) > size {
			return assignments, "partial"
		}
		for _, grant := range *document.Rows {
			grant.ResourceID = strings.ToLower(grant.ResourceID)
			grant.AppRoleID = strings.ToLower(grant.AppRoleID)
			if !assignmentIDPattern.MatchString(grant.ID) || !strings.EqualFold(principal, grant.PrincipalID) ||
				!microsoftObjectIDPattern.MatchString(grant.ResourceID) || !microsoftObjectIDPattern.MatchString(grant.AppRoleID) {
				return assignments, "partial"
			}
			key := grant.ResourceID + "/" + grant.AppRoleID
			if seenRoles[key] {
				return assignments, "partial"
			}
			seenRoles[key] = true
			assignments = append(assignments, grant)
		}
		if document.Next == "" {
			return assignments, "eventual"
		}
		continuation, ok = microsoftNextContinuation(document.Next, microsoftGraphHost, path)
		if !ok || seenTokens[continuation] {
			return assignments, "partial"
		}
		seenTokens[continuation] = true
	}
	return assignments, "partial"
}

func (api *MicrosoftCollectionAPI) appendRoleAssignments(ctx context.Context, request CollectionPageRequest, token []byte, entities, links, objects []json.RawMessage) ([]json.RawMessage, []json.RawMessage, error) {
	subject := request.Subject
	resources := map[string]json.RawMessage{}
	addResource := func(id string) error {
		resourceID := deterministicMicrosoftInventoryID(subject, "microsoft_app_role_resource", id)
		if _, exists := resources[resourceID]; exists {
			return nil
		}
		stable, _ := json.Marshal(map[string]string{"tenant": subject.ID, "principal_id": id})
		raw, err := marshalMicrosoftEntity(resourceID, "microsoft_app_role_resource", "microsoft:app_role_resource:"+id, id, stable, json.RawMessage(`{}`))
		if err == nil {
			resources[resourceID] = raw
		}
		return err
	}
	// A resource principal exposing application roles remains independently
	// visible on a directory read when its clients' assignments can't be read.
	for _, raw := range objects {
		var object struct {
			ID       string `json:"id"`
			AppRoles []struct {
				AllowedMemberTypes []string `json:"allowedMemberTypes"`
			} `json:"appRoles"`
		}
		if err := json.Unmarshal(raw, &object); err != nil {
			return nil, nil, err
		}
		for _, role := range object.AppRoles {
			if slices.Contains(role.AllowedMemberTypes, "Application") && len(entities)+len(resources) < request.RemainingItems {
				if err := addResource(strings.ToLower(object.ID)); err != nil {
					return nil, nil, err
				}
				break
			}
		}
	}
	for i, raw := range entities {
		var entity struct {
			ID             string          `json:"id"`
			Kind           string          `json:"kind"`
			SourceNativeID string          `json:"source_native_id"`
			DisplayName    string          `json:"display_name"`
			Stable         json.RawMessage `json:"stable_fields"`
			Attributes     map[string]any  `json:"attributes"`
		}
		if err := json.Unmarshal(raw, &entity); err != nil {
			return nil, nil, err
		}
		parts := strings.Split(entity.SourceNativeID, ":")
		if len(parts) != 3 || !microsoftObjectIDPattern.MatchString(parts[2]) {
			return nil, nil, ErrInvalid
		}
		principal := parts[2]
		path := "/v1.0/servicePrincipals/" + principal + "/appRoleAssignments"
		scope := "tenants/" + subject.ID + path
		grants, coverage := api.assignments(ctx, token, principal, path, request.RemainingRelationships-len(links))
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		for _, grant := range grants {
			resourceID := deterministicMicrosoftInventoryID(subject, "microsoft_app_role_resource", grant.ResourceID)
			if _, known := resources[resourceID]; !known && len(resources)+len(entities) >= request.RemainingItems {
				coverage = "partial"
				continue
			}
			if err := addResource(grant.ResourceID); err != nil {
				return nil, nil, err
			}
			// A regrant may have a different assignment ID. Retain it as the
			// record of the same principal, resource, application-role route.
			native := "microsoft:app_role:" + principal + ":" + grant.ResourceID + ":" + grant.AppRoleID
			link := providercollection.RelationshipRecord(deterministicMicrosoftInventoryID(subject, "has_permission", native), "has_permission", native, entity.ID, resourceID, map[string]string{"type": "app_role_assignment", "authority_scope": scope, "evidence_kind": "configured", "operation": grant.AppRoleID, "record_id": path + "/" + grant.ID})
			links = append(links, link)
		}
		entity.Attributes["authority_scope"], entity.Attributes["coverage"], entity.Attributes["coverage_record"] = scope, coverage, path
		attrs, _ := json.Marshal(entity.Attributes)
		updated, err := marshalMicrosoftEntity(entity.ID, entity.Kind, entity.SourceNativeID, entity.DisplayName, entity.Stable, attrs)
		if err != nil {
			return nil, nil, err
		}
		entities[i] = updated
	}
	keys := make([]string, 0, len(resources))
	for key := range resources {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entities = append(entities, resources[key])
	}
	return entities, links, nil
}
