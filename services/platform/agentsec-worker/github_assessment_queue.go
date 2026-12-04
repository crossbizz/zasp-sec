package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const githubClaimSQL = `SELECT zasp_code_cloud.github_claim($1::uuid)`
const githubCurrentSQL = `SELECT zasp_code_cloud.github_current($1,$2,$3,$4,$5::uuid)`
const githubFinishSQL = `SELECT zasp_code_cloud.github_finish($1,$2,$3,$4,$5::uuid,$6,$7::jsonb,$8::jsonb)`

type discoveryInstallationReader interface {
	ReadDiscoveryInstallation(context.Context, string, []byte, int64) (githubdiscovery.VerifiedInstallation, error)
}

func (resolver *productionDiscoveryCredentialResolver) readGitHubInstallation(ctx context.Context, subject string) (githubdiscovery.VerifiedInstallation, error) {
	var none githubdiscovery.VerifiedInstallation
	id, err := strconv.ParseInt(subject, 10, 64)
	if resolver == nil || err != nil || id < 1 || strconv.FormatInt(id, 10) != subject {
		return none, errDiscoveryCredentialUnavailable
	}
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return none, err
	}
	client, ok := resolver.config.GitHub.(discoveryInstallationReader)
	if !ok {
		return none, errDiscoveryCredentialUnavailable
	}
	key, err := resolver.config.Secrets.ResolveDiscoverySecret(ctx, resolver.config.GitHubPrivateKeyReference)
	defer clear(key)
	if err != nil {
		return none, errDiscoveryCredentialUnavailable
	}
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return none, err
	}
	return client.ReadDiscoveryInstallation(ctx, resolver.config.GitHubAppID, key, id)
}

type githubAssessmentQueue struct {
	base     workerProcessor
	db       apiserver.JSONDatabase
	api      *githubdiscovery.InstallationCollectionAPI
	resolver *productionDiscoveryCredentialResolver
	feed     *githubdiscovery.PinnedNPMAdvisories
	scanner  *githubdiscovery.BetterleaksScanner
	native   *githubdiscovery.NativeScanner
	key      []byte
}

func addGitHubAssessmentQueue(ctx context.Context, base workerProcessor, db apiserver.JSONDatabase, config workerRuntimeConfig, dependencies *productionDiscoveryDependencies) (workerProcessor, func(), error) {
	if config.GitHubAdvisorySnapshotFile == "" && config.GitHubAdvisorySnapshotSHA256 == "" && config.GitHubSecretScannerFile == "" && config.GitHubSecretFingerprintKeyFile == "" &&
		config.GitHubOpenGrepScannerFile == "" && config.GitHubTrivyScannerFile == "" {
		return base, func() {}, nil
	}
	if config.Mode != workerModeDiscovery || !filepath.IsAbs(config.GitHubAdvisorySnapshotFile) || dependencies == nil || db == nil || base == nil || (config.GitHubSecretScannerFile == "") != (config.GitHubSecretFingerprintKeyFile == "") {
		return nil, nil, errRuntimeUnavailable
	}
	if raw, err := db.QueryJSON(ctx, `SELECT to_jsonb(pg_catalog.to_regprocedure('zasp_code_cloud.github_claim(uuid)') IS NOT NULL)`); err != nil || string(raw) != "true" {
		return nil, nil, errRuntimeUnavailable
	}
	factory, ok := dependencies.Factory.(*productionLiveDiscoveryCollectorFactory)
	if !ok {
		return nil, nil, errRuntimeUnavailable
	}
	resolver, ok := factory.config.Credentials.(*productionDiscoveryCredentialResolver)
	if !ok {
		return nil, nil, errRuntimeUnavailable
	}
	file, err := os.Open(config.GitHubAdvisorySnapshotFile)
	if err != nil {
		return nil, nil, errRuntimeUnavailable
	}
	feed, err := githubdiscovery.LoadNPMAdvisorySnapshot(file, config.GitHubAdvisorySnapshotSHA256)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return nil, nil, errRuntimeUnavailable
	}
	api, err := githubdiscovery.NewInstallationCollectionAPI(factory.config.ProviderTimeout)
	if err != nil {
		return nil, nil, errRuntimeUnavailable
	}
	queue := &githubAssessmentQueue{base: base, db: db, api: api, resolver: resolver, feed: feed}
	if config.GitHubOpenGrepScannerFile != "" || config.GitHubTrivyScannerFile != "" {
		queue.native, err = githubdiscovery.NewNativeScanner(config.GitHubOpenGrepScannerFile, config.GitHubTrivyScannerFile, min(5*time.Second, factory.config.ProviderTimeout))
		if err != nil {
			return nil, nil, errRuntimeUnavailable
		}
	}
	if config.GitHubSecretScannerFile != "" {
		if !filepath.IsAbs(config.GitHubSecretFingerprintKeyFile) {
			return nil, nil, errRuntimeUnavailable
		}
		queue.scanner, err = githubdiscovery.NewBetterleaksScanner(config.GitHubSecretScannerFile, min(5*time.Second, factory.config.ProviderTimeout))
		if err != nil {
			return nil, nil, errRuntimeUnavailable
		}
		keyFile, err := os.Open(config.GitHubSecretFingerprintKeyFile)
		if err != nil {
			return nil, nil, errRuntimeUnavailable
		}
		queue.key, err = io.ReadAll(io.LimitReader(keyFile, 33))
		closeErr := keyFile.Close()
		if err != nil || closeErr != nil || len(queue.key) != 32 {
			clear(queue.key)
			return nil, nil, errRuntimeUnavailable
		}
	}
	return queue, func() { clear(queue.key) }, nil
}

type queuedGitHubAssessment struct {
	OrganizationID       string    `json:"organization_id"`
	WorkspaceID          string    `json:"workspace_id"`
	EnvironmentID        string    `json:"environment_id"`
	ID                   string    `json:"id"`
	RepositoryID         string    `json:"repository_id"`
	Revision             string    `json:"revision"`
	LockfilePath         string    `json:"lockfile_path"`
	InstallationID       int64     `json:"installation_id"`
	OwnerID              int64     `json:"owner_id"`
	ProviderRepositoryID int64     `json:"provider_repository_id"`
	Owner                string    `json:"owner"`
	Repository           string    `json:"repository"`
	RequestedAt          time.Time `json:"requested_at"`
	LeaseExpiresAt       time.Time `json:"lease_expires_at"`
}

func (queue *githubAssessmentQueue) RunOnce(ctx context.Context) error {
	return errors.Join(queue.scanOnce(ctx), queue.base.RunOnce(ctx))
}

func (queue *githubAssessmentQueue) scanOnce(ctx context.Context) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errWorkerExecution
	}
	nonce[6], nonce[8] = nonce[6]&0x0f|0x40, nonce[8]&0x3f|0x80
	lease := fmt.Sprintf("%x-%x-%x-%x-%x", nonce[0:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:16])
	raw, err := queue.db.QueryJSON(ctx, githubClaimSQL, lease)
	if err != nil || string(raw) == "null" {
		return err
	}
	var job queuedGitHubAssessment
	if json.Unmarshal(raw, &job) != nil || !job.LeaseExpiresAt.After(time.Now()) || job.RequestedAt.IsZero() {
		return errWorkerExecution
	}
	o, e1 := domain.ParseProductID(job.OrganizationID)
	w, e2 := domain.ParseProductID(job.WorkspaceID)
	e, e3 := domain.ParseProductID(job.EnvironmentID)
	_, e4 := domain.ParseProductID(job.ID)
	_, e5 := domain.ParseProductID(job.RepositoryID)
	scope, e6 := domain.NewScope(o, w, e)
	if errors.Join(e1, e2, e3, e4, e5, e6) != nil || job.InstallationID < 1 || job.ProviderRepositoryID < 1 || job.OwnerID < 1 {
		return errWorkerExecution
	}
	values := []any{job.OrganizationID, job.WorkspaceID, job.EnvironmentID, job.ID, lease}
	current := func(ctx context.Context) error {
		bound, err := queue.db.QueryJSON(ctx, githubCurrentSQL, values...)
		if err != nil || string(bound) != "true" {
			return errWorkerExecution
		}
		return nil
	}
	effect := sha256.Sum256([]byte(job.ID + "\x00" + lease))
	bounded, cancel, err := collection.WithScopedProductEffect(ctx, hex.EncodeToString(effect[:]), scope, job.LeaseExpiresAt, current)
	if err != nil {
		return err
	}
	defer cancel()
	subject := githubdiscovery.NPMAssessmentSubject{Scope: scope, RepositoryID: job.ProviderRepositoryID, Revision: job.Revision, LockfilePath: job.LockfilePath}
	target := githubdiscovery.SelectedRepositoryAssessment{NPMAssessmentSubject: subject, InstallationID: job.InstallationID, OwnerID: job.OwnerID, Owner: job.Owner, Repository: job.Repository}
	result := githubdiscovery.NPMAssessment{Subject: subject, Coverage: "unknown", Reason: "installation_credential_unavailable"}
	if queue.native != nil {
		result.NativeAssessment = githubdiscovery.UnavailableNativeAssessment()
	}
	if current(bounded) == nil {
		key, err := queue.resolver.config.Secrets.ResolveDiscoverySecret(bounded, queue.resolver.config.GitHubPrivateKeyReference)
		if err == nil && current(bounded) == nil {
			token, err := queue.resolver.config.GitHub.MintDiscoveryInstallationToken(bounded, queue.resolver.config.GitHubAppID, key, job.InstallationID)
			clear(key)
			if err == nil && token.InstallationID == job.InstallationID && token.ExpiresAt.After(time.Now()) {
				result, err = queue.api.AssessSelectedRepository(bounded, token.Token, target, func(ctx context.Context, requested githubdiscovery.SelectedRepositoryAssessment) error {
					if requested != target {
						return errWorkerExecution
					}
					return current(ctx)
				}, queue.feed, githubdiscovery.SelectedRepositoryChecks{Secrets: queue.scanner, FingerprintKey: queue.key, Native: queue.native})
				if err != nil && result.Reason == "" {
					result.Reason = "assessment_unavailable"
				}
			}
			token.Destroy()
		}
		clear(key)
	}
	coverage, receipt, findings := githubAssessmentResult(result)
	finish, err := queue.db.QueryJSON(ctx, githubFinishSQL, append(values, coverage, string(receipt), string(findings))...)
	if err != nil || string(finish) != "true" && string(finish) != "false" {
		return errWorkerExecution
	}
	return nil
}

func githubAssessmentResult(result githubdiscovery.NPMAssessment) (string, json.RawMessage, json.RawMessage) {
	findings := make([]map[string]any, 0, min(len(result.Occurrences), 1000))
	for _, occurrence := range result.Occurrences {
		group := sha256.Sum256([]byte(result.Subject.LockfilePath + "\x00" + occurrence.Name + "\x00" + occurrence.AdvisoryID))
		severity := occurrence.Severity
		if severity == "unknown" {
			severity = "medium"
		}
		finding := map[string]any{"group_key": hex.EncodeToString(group[:]), "observation_key": occurrence.ID, "finding_type": "dependencies",
			"title": "Dependency advisory for " + occurrence.Name, "severity": severity, "original_severity": occurrence.Severity, "location": result.Subject.LockfilePath, "rule": occurrence.AdvisoryID}
		if patch, qualified := result.QualifiedPatches[occurrence.ID]; result.Coverage == "complete" && qualified {
			finding["fix_patch"] = patch
		}
		findings = append(findings, finding)
	}
	if result.SecretAssessment != nil {
		for _, occurrence := range result.SecretAssessment.Occurrences {
			key := sha256.Sum256([]byte(occurrence.Fingerprint + "\x00" + result.Subject.Revision + "\x00" + occurrence.LocationDigest + "\x00" + fmt.Sprint(occurrence.Line)))
			location := occurrence.Path
			if location == "" {
				location = "Location withheld"
			}
			findings = append(findings, map[string]any{"group_key": occurrence.Fingerprint, "observation_key": "secret_" + hex.EncodeToString(key[:]), "finding_type": "code",
				"title": "Credential pattern detected", "severity": "medium", "original_severity": "unknown", "location": location, "rule": occurrence.RuleID})
		}
	}
	if result.NativeAssessment != nil {
		for _, occurrence := range result.NativeAssessment.Occurrences {
			group := sha256.Sum256([]byte(occurrence.Engine + "\x00" + occurrence.Rule))
			location := fmt.Sprintf("%s:%d", occurrence.Path, occurrence.Line)
			key := sha256.Sum256([]byte(hex.EncodeToString(group[:]) + "\x00" + location))
			finding := map[string]any{"group_key": "native_" + hex.EncodeToString(group[:]), "observation_key": "native_" + hex.EncodeToString(key[:]),
				"finding_type": "code", "title": occurrence.Title, "severity": occurrence.Severity, "original_severity": occurrence.OriginalSeverity,
				"location": location, "rule": occurrence.Rule}
			if occurrence.FixEdit != nil && result.NativeAssessment.Code.Status == "complete" {
				finding["fix_edit"] = occurrence.FixEdit
			}
			findings = append(findings, finding)
		}
	}
	if len(findings) > 1000 {
		findings = findings[:1000]
		for _, finding := range findings {
			delete(finding, "fix_edit")
		}
		result.Reason = "observation_limit_exceeded"
		result.Coverage = "partial"
	}
	var secretStatus, secretRotation, secretScanner string
	secretCoverage := "unknown"
	if result.SecretAssessment != nil {
		secretStatus, secretRotation, secretScanner = result.SecretAssessment.SourceStatus, result.SecretAssessment.Rotation, result.SecretAssessment.ScannerVersion
		secretCoverage = result.SecretAssessment.Coverage
	} else if result.SecretReason == "" {
		result.SecretReason = "secret_scan_unavailable"
	}
	coverage := result.Coverage
	if coverage == "complete" && secretCoverage != "complete" || coverage == "unknown" && secretCoverage != "unknown" {
		coverage = "partial"
	}
	reason := result.Reason
	if reason == "" && secretCoverage != "complete" {
		reason = result.SecretReason
		if reason == "" {
			reason = "source_archive_partial"
		}
	}
	if result.NativeAssessment != nil && (result.NativeAssessment.ArchivePartial || result.NativeAssessment.Code.Status == "partial" || result.NativeAssessment.IaC.Status == "partial") {
		if coverage == "complete" {
			coverage, reason = "partial", "native_assessment_incomplete"
		}
	}
	receipt, _ := json.Marshal(map[string]any{"scanner_version": result.ScannerVersion, "advisory_snapshot": result.AdvisorySnapshot,
		"lockfile_digest": result.LockfileDigest, "reason": reason, "package_count": len(result.Packages), "occurrence_count": len(findings),
		"owner_suggestion": result.OwnerSuggestion,
		"npm_coverage":     result.Coverage, "secret_coverage": secretCoverage,
		"secret_scope": "selected_revision_text_files", "secret_status": secretStatus, "secret_rotation": secretRotation, "secret_scanner_version": secretScanner, "secret_reason": result.SecretReason,
		"native_assessment": result.NativeAssessment})
	encoded, _ := json.Marshal(findings)
	return coverage, receipt, encoded
}
