package rolloutreadback

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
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
	key     deploymentverification.Key
	target  deploymentverification.Target
	rollout *deploymentverification.Rollout
}

func (fixture *rolloutFixture) Target(_ context.Context, key deploymentverification.Key) (deploymentverification.Target, error) {
	if fixture.key != key {
		return deploymentverification.Target{}, deploymentverification.ErrTargetUnavailable
	}
	return fixture.target, nil
}
func (fixture *rolloutFixture) ApplyDeployment(_ context.Context, _ deploymentverification.Key, value deploymentverification.Deployment, now time.Time) (deploymentverification.Status, error) {
	_, err := fixture.rollout.RecordDeployment(value, now)
	return fixture.rollout.Status(now), err
}
func (fixture *rolloutFixture) ApplyAssessment(_ context.Context, _ deploymentverification.Key, value deploymentverification.Assessment, now time.Time) (deploymentverification.Status, error) {
	_, err := fixture.rollout.RecordAssessment(value, now)
	return fixture.rollout.Status(now), err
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

// T-G07-a/b and T-G09-a. The integration uses the digest-validating ECR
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
	clock := func() time.Time { return time.Now().UTC() }
	const mime = "application/vnd.oci.image.manifest.v1+json"
	rawManifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"digest":"sha256:%x","mediaType":"application/vnd.oci.image.config.v1+json","size":2},"layers":[]}`, mime, sha256.Sum256([]byte("{}")))
	replacement := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(rawManifest)))
	old := "sha256:" + strings.Repeat("1", 64)
	target := deploymentverification.Target{Scope: scope, FindingID: id(), OccurrenceID: id(), WorkloadID: id(), DeploymentReaderID: id(), AssessmentReaderID: id(),
		DeploymentUID: "deployment-uid", ServiceUID: "service-uid", ContainerName: "api", AffectedDigest: old, ReplacementDigest: replacement,
		Ecosystem: "npm", Package: "client", Advisory: "ZADV-026", AffectedVersion: "2.4.1", ReplacementVersion: "2.4.2", Freshness: time.Hour}
	change, err := deploymentverification.NewRollout(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := change.RecordChange(deploymentverification.ChangeMerged); err != nil {
		t.Fatal(err)
	}
	key := deploymentverification.Key{Scope: scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
	observer := Observer{Store: &rolloutFixture{key: key, target: target, rollout: change}, Clock: clock}
	effect, registryEffect := strings.Repeat("2", 64), strings.Repeat("a", 64)
	withEffect := func(id string) context.Context {
		t.Helper()
		ctx, cancel, err := collection.WithScopedProductEffect(t.Context(), id, scope, clock().Add(time.Minute), func(context.Context) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cancel)
		return ctx
	}
	workloadCtx, registryCtx := withEffect(effect), withEffect(registryEffect)
	replicas := 2
	reader := workloadFixture(func(_ context.Context, _ []byte, _ kubernetesdiscovery.DeploymentReadbackRequest) (kubernetesdiscovery.DeploymentReadback, error) {
		res := kubernetesdiscovery.DeploymentReadback{DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName, ObservedAt: clock(), ExpectedReplicas: 3}
		for n, uid := range []string{"pod-a", "pod-b", "pod-c"} {
			digest := old
			if n < replicas {
				digest = replacement
			}
			res.Instances = append(res.Instances, deploymentverification.Instance{UID: uid, Digest: digest, Eligible: true})
		}
		return res, nil
	})
	request := kubernetesdiscovery.DeploymentReadbackRequest{Scope: scope, EffectID: effect, DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName}
	observe := func(cursor uint64) deploymentverification.Status {
		t.Helper()
		status, err := observer.ObserveDeployment(workloadCtx, key, request, EvidencePosition{ReaderID: target.DeploymentReaderID, EvidenceID: id(), Cursor: cursor}, reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	if status := observe(1); status.Coverage != deploymentverification.CoveragePartial || status.OnReplacement != 2 || status.CurrentlyVerified {
		t.Fatalf("mixed rollout: %+v", status)
	}
	replicas = 3
	if status := observe(2); status.CurrentlyVerified || status.CoverageReason != "assessment_evidence_missing" {
		t.Fatalf("replacement without SBOM: %+v", status)
	}
	source := ecrdiscovery.Source{Scope: scope, AccountID: "123456789012", Region: "us-east-1", Repository: "support/api"}
	registry := registryFixture(func(_ context.Context, input *ecr.BatchGetImageInput, _ ...func(*ecr.Options)) (*ecr.BatchGetImageOutput, error) {
		if aws.ToString(input.RegistryId) != source.AccountID || aws.ToString(input.RepositoryName) != source.Repository || len(input.ImageIds) != 1 || aws.ToString(input.ImageIds[0].ImageDigest) != replacement || input.ImageIds[0].ImageTag != nil {
			t.Fatal("registry request was unscoped")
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
	position := EvidencePosition{ReaderID: target.AssessmentReaderID, EvidenceID: id(), Cursor: 1}
	if _, err := observer.ObserveNPMImage(workloadCtx, key, image, position, NPMImageReader{Registry: registry, Source: source, Advisories: feed}); err == nil {
		t.Fatal("one connector's effect authorized another connector's read")
	}
	if status, err := observer.ObserveNPMImage(registryCtx, key, image, position, NPMImageReader{Registry: registry, Source: source, Advisories: feed}); err != nil || !status.CurrentlyVerified || status.LastVerification.AssessmentEvidenceID != position.EvidenceID {
		t.Fatalf("verified replacement: %+v, %v", status, err)
	}
	request.DeploymentUID = "another-deployment"
	if _, err := observer.ObserveDeployment(workloadCtx, key, request, EvidencePosition{ReaderID: target.DeploymentReaderID, EvidenceID: id(), Cursor: 3}, reader, nil); !errors.Is(err, deploymentverification.ErrEvidence) {
		t.Fatalf("foreign Deployment accepted: %v", err)
	}
}
