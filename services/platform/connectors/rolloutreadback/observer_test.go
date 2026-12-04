package rolloutreadback

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/ecrdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/kubernetesdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type rolloutFixture struct {
	key   deploymentverification.Key
	state struct {
		Target     deploymentverification.Target      `json:"target"`
		Checkpoint *deploymentverification.Checkpoint `json:"checkpoint"`
		Version    int64                              `json:"version"`
	}
	receipts int
}

func (fixture *rolloutFixture) QueryJSON(_ context.Context, command string, args ...any) (json.RawMessage, error) {
	key := fixture.key
	if len(args) < 5 || args[0] != key.Scope.OrganizationID().String() || args[1] != key.Scope.WorkspaceID().String() ||
		args[2] != key.Scope.EnvironmentID().String() || args[3] != key.FindingID.String() || args[4] != key.OccurrenceID.String() {
		return json.RawMessage("null"), nil
	}
	switch {
	case strings.HasPrefix(command, "SELECT zasp_code_cloud.load_rollout(") && len(args) == 5:
		return json.Marshal(fixture.state)
	case strings.HasPrefix(command, "SELECT to_jsonb(zasp_code_cloud.commit_rollout(") && len(args) == 11:
		if args[5] != fixture.state.Version {
			return json.RawMessage("false"), nil
		}
		var checkpoint *deploymentverification.Checkpoint
		if err := json.Unmarshal([]byte(args[6].(string)), &checkpoint); err != nil {
			return nil, err
		}
		fixture.state.Checkpoint = checkpoint
		if args[10] != "null" {
			fixture.receipts++
		}
		fixture.state.Version++
		return json.RawMessage("true"), nil
	default:
		return nil, deploymentverification.ErrEvidence
	}
}

type registryFixture func(context.Context, *ecr.BatchGetImageInput, ...func(*ecr.Options)) (*ecr.BatchGetImageOutput, error)

func (fixture registryFixture) BatchGetImage(ctx context.Context, value *ecr.BatchGetImageInput, opts ...func(*ecr.Options)) (*ecr.BatchGetImageOutput, error) {
	return fixture(ctx, value, opts...)
}

type workloadFixture func(context.Context, []byte, kubernetesdiscovery.DeploymentReadbackRequest) (kubernetesdiscovery.DeploymentReadback, error)

func (fixture workloadFixture) ReadDeployment(ctx context.Context, credential []byte, target kubernetesdiscovery.DeploymentReadbackRequest) (kubernetesdiscovery.DeploymentReadback, error) {
	return fixture(ctx, credential, target)
}

type advisoryFixture func(context.Context, []githubdiscovery.NPMIdentity) (string, []githubdiscovery.NPMAdvisoryMatch, error)

func (fixture advisoryFixture) MatchNPMVersions(ctx context.Context, versions []githubdiscovery.NPMIdentity) (string, []githubdiscovery.NPMAdvisoryMatch, error) {
	return fixture(ctx, versions)
}

// T-R10, T-R11, T-G07-a/b and T-G09-a. The integration uses the digest-validating ECR
// implementation, a signed SBOM and an independently scoped workload read.
func TestObserverAppliesIndependentProviderReadbacks(t *testing.T) {
	id := func() domain.ProductID {
		t.Helper()
		value, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	scope, err := domain.NewScope(id(), id(), id())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 19, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	const mime = "application/vnd.oci.image.manifest.v1+json"
	const repository = "123456789012.dkr.ecr.us-east-1.amazonaws.com/support/api"
	rawManifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"digest":"sha256:%x","mediaType":"application/vnd.oci.image.config.v1+json","size":2},"layers":[]}`, mime, sha256.Sum256([]byte("{}")))
	replacement := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(rawManifest)))
	old := "sha256:" + strings.Repeat("1", 64)
	target := deploymentverification.Target{Scope: scope, FindingID: id(), OccurrenceID: id(), WorkloadID: id(), DeploymentReaderID: id(), AssessmentReaderID: id(),
		DeploymentUID: "deployment-uid", ServiceUID: "service-uid", ContainerName: "api", AffectedDigest: old, ReplacementDigest: replacement,
		Ecosystem: "npm", Package: "client", Advisory: "ZADV-026", AffectedVersion: "2.4.1", ReplacementVersion: "2.4.2", Freshness: time.Hour}
	key := deploymentverification.Key{Scope: scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
	db := &rolloutFixture{key: key}
	db.state.Target = target
	store, err := deploymentverification.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	observer := Observer{Store: store, Clock: clock}
	effect, registryEffect := strings.Repeat("2", 64), strings.Repeat("a", 64)
	withEffect := func(id string) context.Context {
		t.Helper()
		ctx, cancel, err := collection.WithScopedProductEffect(t.Context(), id, scope, time.Now().Add(time.Minute), func(context.Context) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cancel)
		return ctx
	}
	workloadCtx, registryCtx := withEffect(effect), withEffect(registryEffect)
	replicas := 0
	workloadDenied := false
	workloadErr := errors.New("mock workload denied read")
	reader := workloadFixture(func(_ context.Context, _ []byte, _ kubernetesdiscovery.DeploymentReadbackRequest) (kubernetesdiscovery.DeploymentReadback, error) {
		if workloadDenied {
			return kubernetesdiscovery.DeploymentReadback{}, workloadErr
		}
		res := kubernetesdiscovery.DeploymentReadback{DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName, ObservedAt: clock(), ExpectedReplicas: 3}
		for n, uid := range []string{"pod-a", "pod-b", "pod-c"} {
			digest := old
			if n < replicas {
				digest = replacement
			}
			res.Instances = append(res.Instances, deploymentverification.Instance{UID: uid, Digest: digest, Eligible: true, ImageRepository: repository})
		}
		return res, nil
	})
	request := kubernetesdiscovery.DeploymentReadbackRequest{Scope: scope, EffectID: effect, DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName}
	workloadPosition := EvidencePosition{ReaderID: target.DeploymentReaderID}
	observe := func() (deploymentverification.Status, error) {
		t.Helper()
		workloadPosition.EvidenceID = id()
		workloadPosition.Cursor++
		return observer.ObserveDeployment(workloadCtx, key, request, workloadPosition, reader, nil)
	}
	source := ecrdiscovery.Source{Scope: scope, AccountID: "123456789012", Region: "us-east-1", Repository: "support/api"}
	registryReads := 0
	registryDenied := false
	replaceWorkloadDuringRead := false
	registry := registryFixture(func(_ context.Context, input *ecr.BatchGetImageInput, options ...func(*ecr.Options)) (*ecr.BatchGetImageOutput, error) {
		var opts ecr.Options
		for _, set := range options {
			set(&opts)
		}
		if opts.Region != source.Region || aws.ToString(input.RegistryId) != source.AccountID || aws.ToString(input.RepositoryName) != source.Repository ||
			len(input.ImageIds) != 1 || aws.ToString(input.ImageIds[0].ImageDigest) != replacement || input.ImageIds[0].ImageTag != nil {
			t.Fatal("registry request was unscoped")
		}
		registryReads++
		if registryDenied {
			return nil, errors.New("mock registry denied read")
		}
		if replaceWorkloadDuringRead {
			replicas = 0
			if status, err := observe(); err != nil || status.CurrentlyVerified {
				t.Fatalf("competing deployment: %+v %v", status, err)
			}
		}
		return &ecr.BatchGetImageOutput{Images: []types.Image{{RegistryId: aws.String(source.AccountID), RepositoryName: aws.String(source.Repository), ImageId: &types.ImageIdentifier{ImageDigest: aws.String(replacement)}, ImageManifest: aws.String(rawManifest), ImageManifestMediaType: aws.String(mime)}}}, nil
	})
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	grant := assessmentreport.Grant{Scope: scope, ProducerID: target.AssessmentReaderID, ApplicationID: id(), PublicKey: public, Subject: assessmentreport.Subject{ImageDigest: replacement}, ExpiresAt: clock().Add(time.Hour)}
	component := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","purl":"pkg:npm/client@2.4.2"}]}`)
	envelope := assessmentreport.Envelope{OrganizationID: scope.OrganizationID().String(), WorkspaceID: scope.WorkspaceID().String(), EnvironmentID: scope.EnvironmentID().String(), ProducerID: grant.ProducerID.String(), ApplicationID: grant.ApplicationID.String(),
		RunID: "build-42", Subject: grant.Subject, Format: assessmentreport.FormatCycloneDX, ReportDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(component)), Coverage: "complete", ObservedAt: clock()}
	image := ImageReadback{EffectID: registryEffect, RunningDigest: replacement, Grant: grant, Envelope: envelope, Report: component, Signature: ed25519.Sign(private, envelope.SigningMessage())}
	feed := advisoryFixture(func(_ context.Context, query []githubdiscovery.NPMIdentity) (string, []githubdiscovery.NPMAdvisoryMatch, error) {
		if len(query) != 1 || query[0] != (githubdiscovery.NPMIdentity{Name: "client", Version: "2.4.2"}) {
			t.Fatalf("advisory query: %v", query)
		}
		return "feed-42", nil, nil
	})
	registryReader := NPMImageReader{Registry: registry, Source: source, Platform: ecrdiscovery.Platform{OS: "linux", Architecture: "amd64"}, Advisories: feed}
	position := EvidencePosition{ReaderID: target.AssessmentReaderID}
	assess := func(ctx context.Context) (deploymentverification.Status, error) {
		position.EvidenceID = id()
		position.Cursor++
		image.DeploymentEvidenceID = workloadPosition.EvidenceID
		return observer.ObserveNPMImage(ctx, key, image, position, registryReader)
	}
	if _, err := assess(workloadCtx); err == nil || registryReads != 0 {
		t.Fatal("one connector's effect authorized another connector's read")
	}
	if _, err := observe(); err != nil {
		t.Fatal(err)
	}
	if _, err := assess(registryCtx); !errors.Is(err, deploymentverification.ErrRunningImageUnconfirmed) || registryReads != 0 {
		t.Fatalf("unobserved replacement admitted: %v, reads=%d", err, registryReads)
	}
	replicas = 2
	if status, err := observe(); err != nil || status.Coverage != deploymentverification.CoveragePartial || status.OnReplacement != 2 {
		t.Fatalf("mixed rollout: %+v, %v", status, err)
	}
	foreign := key
	foreign.OccurrenceID = id()
	image.DeploymentEvidenceID = workloadPosition.EvidenceID
	if _, err := observer.ObserveNPMImage(registryCtx, foreign, image, EvidencePosition{ReaderID: target.AssessmentReaderID, EvidenceID: id(), Cursor: 1}, registryReader); !errors.Is(err, deploymentverification.ErrTargetUnavailable) || registryReads != 0 {
		t.Fatalf("foreign occurrence reached the registry: %v", err)
	}
	wrongRegistry := registryReader
	wrongRegistry.Source.Repository = "isolated/peer"
	if _, err := observer.ObserveNPMImage(registryCtx, key, image, EvidencePosition{ReaderID: target.AssessmentReaderID, EvidenceID: id(), Cursor: 1}, wrongRegistry); !errors.Is(err, deploymentverification.ErrRunningImageUnconfirmed) || registryReads != 0 {
		t.Fatalf("unobserved repository reached the registry: %v", err)
	}
	if status, err := assess(registryCtx); err != nil || status.CurrentlyVerified || db.receipts != 0 {
		t.Fatalf("assessment closed a two-of-three rollout: %+v, %v", status, err)
	}
	registryDenied = true
	if status, err := assess(registryCtx); !errors.Is(err, ecrdiscovery.ErrUnavailable) || status.CurrentlyVerified {
		t.Fatalf("denied registry read verified exposure: %+v, %v", status, err)
	}
	registryDenied = false
	replicas = 3
	if status, err := observe(); err != nil || status.CurrentlyVerified || status.CoverageReason != "assessment_incomplete" {
		t.Fatalf("replacement after a denied SBOM: %+v, %v", status, err)
	}
	observer.Clock = func() time.Time { return now.Add(target.Freshness) }
	before := registryReads
	if _, err := assess(registryCtx); !errors.Is(err, deploymentverification.ErrRunningImageUnconfirmed) || registryReads != before {
		t.Fatalf("stale deployment reached the registry: %v", err)
	}
	observer.Clock = clock
	now = now.Add(time.Minute)
	if _, err := observe(); err != nil {
		t.Fatal(err)
	}
	replaceWorkloadDuringRead = true
	if _, err := assess(registryCtx); !errors.Is(err, deploymentverification.ErrRunningImageUnconfirmed) || db.receipts != 0 {
		t.Fatalf("assessment survived a competing rollout: %v, receipts=%d", err, db.receipts)
	}
	replaceWorkloadDuringRead = false
	replicas = 3
	if _, err := observe(); err != nil {
		t.Fatal(err)
	}
	if status, err := assess(registryCtx); err != nil || !status.CurrentlyVerified || status.LastVerification.AssessmentEvidenceID != position.EvidenceID ||
		status.LastVerification.DeploymentEvidenceID != workloadPosition.EvidenceID || db.receipts != 1 {
		t.Fatalf("verified replacement: %+v, %v", status, err)
	}
	workloadDenied = true
	if status, err := observe(); !errors.Is(err, workloadErr) || status.CurrentlyVerified || status.LastVerification == nil ||
		status.CoverageReason != "deployment_read_incomplete" || db.receipts != 1 {
		t.Fatalf("denied workload read erased or reused historic verification: %+v, %v", status, err)
	}
	before = registryReads
	if _, err := assess(registryCtx); !errors.Is(err, deploymentverification.ErrRunningImageUnconfirmed) || registryReads != before {
		t.Fatalf("uncovered workload reached the registry: %v", err)
	}
	request.DeploymentUID = "another-deployment"
	if _, err := observer.ObserveDeployment(workloadCtx, key, request, EvidencePosition{ReaderID: target.DeploymentReaderID, EvidenceID: id(), Cursor: 3}, reader, nil); !errors.Is(err, deploymentverification.ErrEvidence) {
		t.Fatalf("foreign Deployment accepted: %v", err)
	}
}
