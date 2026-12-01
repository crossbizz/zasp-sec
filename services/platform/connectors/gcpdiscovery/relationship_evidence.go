package gcpdiscovery

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/internal/providercollection"
)

// Project policy bindings prove configured grants at this project. They do
// not summarize ancestor policies, IAM denies, or successful operations.
func projectIAMRelationships(subject collection.SubjectBinding, project gcpProject, identities gcpIdentities, known func(string) bool, projectID, scope string) ([]json.RawMessage, string) {
	coverage := identities.policyCoverage
	var links []json.RawMessage
	seen := map[string]bool{}
	for _, binding := range identities.bindings {
		if !gcpRolePattern.MatchString(binding.Role) || len(binding.Members) == 0 {
			coverage = "partial"
			continue
		}
		qualifier, kind := "", "project_iam_binding"
		if binding.Condition != nil {
			if binding.Condition.Expression == "" {
				coverage = "partial"
				continue
			}
			qualifier = fmt.Sprintf("/condition-sha256/%x", sha256.Sum256([]byte(binding.Condition.Expression)))
			kind = "conditional_project_iam_binding"
		}
		for _, member := range binding.Members {
			email, isServiceAccount := strings.CutPrefix(member, "serviceAccount:")
			if !isServiceAccount {
				continue
			}
			accountID := gcpInventoryID(subject, "gcp_service_account", "gcp:service_account:"+email)
			if !gcpServiceAccountPattern.MatchString(email) || !known(accountID) {
				coverage = "partial"
				continue
			}
			record := "projects/" + project.ID + "/bindings/" + binding.Role + "/members/" + member + qualifier
			if seen[record] {
				continue
			}
			seen[record] = true
			links = append(links, gcpVerifiedRelationship(subject, "has_permission", record, accountID, projectID, kind, scope, record, binding.Role))
		}
	}
	return links, coverage
}

func gcpVerifiedRelationship(subject collection.SubjectBinding, kind, native, from, to, relationshipType, scope, record, operation string) json.RawMessage {
	attributes := map[string]string{"authority_scope": scope, "record_id": record, "type": relationshipType, "evidence_kind": "configured"}
	if operation != "" {
		attributes["operation"] = operation
	}
	return providercollection.RelationshipRecord(gcpInventoryID(subject, "relationship", native), kind, native, from, to, attributes)
}

type gcpTrafficStatus struct {
	Revision string `json:"revision"`
	Percent  int    `json:"percent"`
	Tag      string `json:"tag"`
}

func (t gcpTrafficStatus) revisionName(service string, project gcpProject) (string, bool) {
	if t.Percent < 0 || t.Percent > 100 || t.Tag != "" && !gcpResourceSegmentPattern.MatchString(t.Tag) {
		return "", false
	}
	if t.Percent == 0 && t.Tag == "" {
		return "", true
	}
	revision := t.Revision
	if strings.Contains(revision, "/") {
		// Accept the v2 reference only when the project, location, and
		// service match the listing. API requests always use our own host.
		prefix := service + "/revisions/"
		numeric := strings.Replace(prefix, "projects/"+project.ID+"/", "projects/"+project.Number+"/", 1)
		revision = strings.TrimPrefix(strings.TrimPrefix(revision, prefix), numeric)
	}
	return revision, gcpResourceSegmentPattern.MatchString(revision)
}

// Traffic statuses name the reconciled revision (including for LATEST).
// Tagged revisions remain addressable even at zero percent. A revision GET
// identifies its own service account independently of the service template.
func (api *GCPCollectionAPI) readServingRevisions(ctx context.Context, token []byte, subject collection.SubjectBinding, project gcpProject, workload gcpWorkload, parentID string, known func(string) bool, read *projectRead) error {
	traffic := map[string][]string{}
	for _, t := range workload.trafficStatuses {
		revision, ok := t.revisionName(workload.resource.Name, project)
		if !ok || revision == "" {
			continue
		}
		label := strconv.Itoa(t.Percent) + "%"
		if t.Tag != "" {
			label += " tag " + t.Tag
		}
		traffic[revision] = append(traffic[revision], label)
	}
	names := make([]string, 0, len(traffic))
	for name := range traffic {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		revision := workload.resource.Name + "/revisions/" + name
		path := "/v2/" + revision
		var response struct {
			Name           string `json:"name"`
			ServiceAccount string `json:"serviceAccount"`
		}
		outcome, err := api.call(ctx, token, http.MethodGet, gcpRunHost, path, "", nil, &response)
		if err != nil {
			return err
		}
		account := gcpServiceAccountOrEmpty(response.ServiceAccount)
		// Some services return the project number instead of its ID.
		if response.Name != revision && response.Name != strings.Replace(revision, "projects/"+project.ID+"/", "projects/"+project.Number+"/", 1) {
			account = ""
		}
		acctID := gcpInventoryID(subject, "gcp_service_account", "gcp:service_account:"+account)
		coverage := "partial"
		if outcome == outcomeDenied {
			coverage = "denied"
		}
		sort.Strings(traffic[name])
		trafficLabel := strings.Join(traffic[name], ", ")
		attrs := map[string]any{"authority_scope": revision + "/serviceAccount", "coverage_record": path, "traffic": trafficLabel}
		if account != "" && outcome == outcomeOK {
			attrs["service_account"] = account
			if known(acctID) {
				coverage = "complete"
			}
		}
		attrs["coverage"] = coverage
		revisionID := gcpInventoryID(subject, "gcp_cloud_run_revision", revision)
		entity, ok := gcpEntity(revisionID, "gcp_cloud_run_revision", "gcp:"+revision, name, map[string]any{"name": name, "location": workload.resource.Location, "object_type": "cloud_run_revision", "project": project.ID, "scope": subject.ID}, attrs)
		if !ok {
			return ErrProvider
		}
		read.entities = append(read.entities, entity)
		read.relationships = append(read.relationships, gcpVerifiedRelationship(subject, "contains", revision+"/serving", parentID, revisionID, "traffic_serving_revision", workload.resource.Name+"/trafficStatuses", "/v2/"+workload.resource.Name+"/trafficStatuses/"+name, trafficLabel))
		if coverage == "complete" {
			read.relationships = append(read.relationships, gcpVerifiedRelationship(subject, "uses_identity", revision+"/serviceAccount/"+account, revisionID, acctID, "revision_service_account", revision+"/serviceAccount", path, ""))
		}
	}
	return nil
}
