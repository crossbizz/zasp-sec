package kubernetesdiscovery

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// T-G09-a and T-G10 provider fixture, from the Kubernetes reader through the
// production evidence evaluator with a synthetic digest-bound assessment.
func TestKubernetesDeploymentReadbackDrivesVerificationAndRollback(t *testing.T) {
	target := deploymentReadbackTarget(t)
	oldDigest := "sha256:" + strings.Repeat("1", 64)
	newDigest := "sha256:" + strings.Repeat("2", 64)
	policy := deploymentverification.Target{
		Scope: target.Scope, FindingID: deploymentReadbackID(t, 10), OccurrenceID: deploymentReadbackID(t, 11), WorkloadID: deploymentReadbackID(t, 12),
		DeploymentReaderID: deploymentReadbackID(t, 13), AssessmentReaderID: deploymentReadbackID(t, 14),
		DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName,
		AffectedDigest: oldDigest, ReplacementDigest: newDigest, AffectedVersion: "2.4.1", ReplacementVersion: "2.4.2",
		Ecosystem: "npm", Package: "@northstar/request-kit", Advisory: "ZADV-026", Freshness: 15 * time.Minute,
	}
	rollout, err := deploymentverification.NewRollout(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := rollout.RecordChange(deploymentverification.ChangeMerged); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 3, 19, 0, 0, 0, time.UTC)
	assessment := deploymentverification.Assessment{
		Observation: deploymentverification.Observation{Scope: target.Scope, ReaderID: policy.AssessmentReaderID, EvidenceID: deploymentReadbackID(t, 15), Cursor: 1, ObservedAt: start, IngestedAt: start},
		Digest:      newDigest, Ecosystem: policy.Ecosystem, Package: policy.Package, Advisory: policy.Advisory, Complete: true, Versions: []string{"2.4.2"},
	}
	if receipt, err := rollout.RecordAssessment(assessment, start); err != nil || receipt != nil {
		t.Fatalf("assessment closed exposure by itself: %+v, %v", receipt, err)
	}
	for index := 1; index <= 4; index++ {
		now := start.Add(time.Duration(index) * time.Minute)
		responses := deploymentReadbackResponses()
		if index == 2 || index == 3 {
			responses[2].body = strings.Replace(responses[2].body, oldDigest, newDigest, 1)
		}
		if index == 3 {
			responses[4].status = http.StatusForbidden
		}
		api, err := newKubernetesCollectionAPI("https://cluster.example", &kubernetesRoundTripper{responses: responses}, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		api.clock = func() time.Time { return now }
		ctx := deploymentReadbackContext(t, target, func(context.Context) error { return nil })
		read, readErr := api.ReadDeployment(ctx, []byte("synthetic-kubernetes-test-token"), target)
		observation := deploymentverification.Observation{
			Scope: target.Scope, ReaderID: policy.DeploymentReaderID, EvidenceID: deploymentReadbackID(t, 15+index),
			Cursor: uint64(index), ObservedAt: now, IngestedAt: now,
		}
		deployment := deploymentverification.Deployment{
			Observation: observation, WorkloadID: policy.WorkloadID, DeploymentUID: read.DeploymentUID, ServiceUID: read.ServiceUID, ContainerName: read.ContainerName,
			Complete: readErr == nil, ExpectedReplicas: read.ExpectedReplicas, Instances: read.Instances,
		}
		if readErr != nil {
			deployment.DeploymentUID = target.DeploymentUID
			deployment.ServiceUID = target.ServiceUID
			deployment.ContainerName = target.ContainerName
		}
		receipt, err := rollout.RecordDeployment(deployment, now)
		if err != nil || (index == 3) != (readErr != nil) {
			t.Fatalf("step %d read-back result: %v, %v", index, readErr, err)
		}
		status := rollout.Status(now)
		switch index {
		case 1:
			if receipt != nil || status.Coverage != deploymentverification.CoveragePartial || status.OnReplacement != 2 || status.Eligible != 3 {
				t.Fatalf("mixed rollout: %+v", status)
			}
		case 2:
			if receipt == nil || !status.CurrentlyVerified || status.OnReplacement != 3 || receipt.AssessmentEvidenceID != assessment.EvidenceID {
				t.Fatalf("complete rollout: %+v, %+v", status, receipt)
			}
		case 3:
			if receipt != nil || status.CurrentlyVerified || status.Coverage != deploymentverification.CoverageUnknown || status.LastVerification == nil {
				t.Fatalf("coverage loss: %+v", status)
			}
		case 4:
			if receipt == nil || receipt.Disposition != deploymentverification.DispositionReopened || status.LastVerification == nil || status.CurrentlyVerified {
				t.Fatalf("rollback: %+v, %+v", status, receipt)
			}
		}
	}
}

// T-G06-b and T-G09-b transport fixtures. The partner read-back requires
// executing the same connector against an authorized cluster and registry.
func TestKubernetesDeploymentReadbackIncludesDrainingEndpoint(t *testing.T) {
	target := deploymentReadbackTarget(t)
	responses := deploymentReadbackResponses()
	transport := &kubernetesRoundTripper{responses: responses}
	api, err := newKubernetesCollectionAPI("https://cluster.example", transport, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	observedAt := time.Date(2026, 12, 3, 19, 0, 0, 0, time.UTC)
	api.clock = func() time.Time { return observedAt }
	ctx := deploymentReadbackContext(t, target, func(context.Context) error { return nil })
	value, err := api.ReadDeployment(ctx, []byte("synthetic-kubernetes-test-token"), target)
	if err != nil || value.ExpectedReplicas != 3 || len(value.Instances) != 3 || !value.ObservedAt.Equal(observedAt) ||
		value.DeploymentUID != target.DeploymentUID || value.ServiceUID != target.ServiceUID || value.ContainerName != target.ContainerName {
		t.Fatalf("read-back: %+v, %v", value, err)
	}
	for index, instance := range value.Instances {
		wantDigest := "sha256:" + strings.Repeat("2", 64)
		if index == 0 {
			wantDigest = "sha256:" + strings.Repeat("1", 64)
		}
		if !instance.Eligible || instance.Digest != wantDigest || instance.ImageRepository != "ecr.example/support" {
			t.Fatalf("replica %d: %+v", index, instance)
		}
	}
	if len(transport.requests) != 7 || transport.requests[3].URL.Query().Get("continue") != "next-pods" ||
		transport.requests[4].URL.Query().Get("labelSelector") != "kubernetes.io/service-name=support" {
		t.Fatalf("wrong read sequence: %v", transport.requests)
	}
	for _, request := range transport.requests {
		if request.Method != http.MethodGet || !strings.Contains(request.URL.Path, "/namespaces/prod/") {
			t.Fatalf("wrong request scope or effect: %s %s", request.Method, request.URL.Path)
		}
	}
}

func TestKubernetesDeploymentReadbackRejectsIncompleteOrUnscopedReads(t *testing.T) {
	for name, test := range map[string]struct {
		modify  func([]kubernetesHTTPResponse)
		failure collection.FailureCode
	}{
		"pod pagination denied": {modify: func(response []kubernetesHTTPResponse) { response[3].status = http.StatusForbidden }, failure: collection.FailureDenied},
		"pod snapshot version changes": {modify: func(response []kubernetesHTTPResponse) {
			response[3].body = strings.Replace(response[3].body, `"resourceVersion":"21"`, `"resourceVersion":"22"`, 1)
		}, failure: collection.FailureMalformed},
		"endpoint owner changed": {modify: func(response []kubernetesHTTPResponse) {
			response[4].body = strings.Replace(response[4].body, "service-uid", "other-service-uid", 1)
		}, failure: collection.FailureMalformed},
		"endpoint points outside workload": {modify: func(response []kubernetesHTTPResponse) {
			response[4].body = strings.Replace(response[4].body, "pod-1", "other-pod", 1)
		}, failure: collection.FailureRetryable},
		"deployment changes during snapshot": {modify: func(response []kubernetesHTTPResponse) {
			response[5].body = strings.Replace(response[5].body, `"resourceVersion":"19"`, `"resourceVersion":"30"`, 1)
		}, failure: collection.FailureRetryable},
		"service recreated": {modify: func(response []kubernetesHTTPResponse) {
			response[6].body = strings.Replace(response[6].body, "service-uid", "new-service-uid", 1)
		}, failure: collection.FailureRetryable},
	} {
		t.Run(name, func(t *testing.T) {
			target := deploymentReadbackTarget(t)
			responses := deploymentReadbackResponses()
			test.modify(responses)
			transport := &kubernetesRoundTripper{responses: responses}
			api, err := newKubernetesCollectionAPI("https://cluster.example", transport, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			credential := []byte("synthetic-kubernetes-test-token")
			if _, err := api.ReadDeployment(context.Background(), credential, target); !errors.Is(err, collection.ErrContract) || len(transport.requests) != 0 {
				t.Fatalf("read reached provider without scope authority: %v", err)
			}
			ctx := deploymentReadbackContext(t, target, func(context.Context) error { return nil })
			value, err := api.ReadDeployment(ctx, credential, target)
			if !kubernetesFailureHasCode(err, test.failure) || len(value.Instances) != 0 || !value.ObservedAt.IsZero() {
				t.Fatalf("partial snapshot exposed coverage: %+v, %v", value, err)
			}
			if test.failure == collection.FailureDenied {
				var permission *DeploymentReadbackPermission
				if !errors.As(err, &permission) || permission.Verb != "list" || permission.Resource != "pods" {
					t.Fatalf("missing permission not reported: %v", err)
				}
			}
		})
	}
}

func TestKubernetesDeploymentReadbackDoesNotUseLocalConfigDigestAsManifest(t *testing.T) {
	target := deploymentReadbackTarget(t)
	responses := deploymentReadbackResponses()
	responses[2].body = strings.Replace(responses[2].body, "docker-pullable://ecr.example/support@", "containerd://", 1)
	api, err := newKubernetesCollectionAPI("https://cluster.example", &kubernetesRoundTripper{responses: responses}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := deploymentReadbackContext(t, target, func(context.Context) error { return nil })
	value, err := api.ReadDeployment(ctx, []byte("synthetic-kubernetes-test-token"), target)
	if err != nil || !value.Instances[0].Eligible || value.Instances[0].Digest != "" || value.Instances[0].ImageRepository != "" {
		t.Fatalf("local image ID falsely supplied a manifest digest: %+v, %v", value, err)
	}
}

func deploymentReadbackTarget(t *testing.T) DeploymentReadbackRequest {
	t.Helper()
	scope, err := domain.NewScope(deploymentReadbackID(t, 1), deploymentReadbackID(t, 2), deploymentReadbackID(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	return DeploymentReadbackRequest{Scope: scope, EffectID: strings.Repeat("a", 64), Namespace: "prod", DeploymentName: "support", DeploymentUID: "deployment-uid", ServiceName: "support", ServiceUID: "service-uid", ContainerName: "api"}
}

func deploymentReadbackID(t *testing.T, index int) domain.ProductID {
	t.Helper()
	id, err := domain.ParseProductID(fmt.Sprintf("pid_3fc15135-c667-4a76-a80e-%012d", index))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func deploymentReadbackContext(t *testing.T, target DeploymentReadbackRequest, check func(context.Context) error) context.Context {
	t.Helper()
	ctx, cancel, err := collection.WithScopedProductEffect(context.Background(), target.EffectID, target.Scope, time.Now().Add(5*time.Second), check)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	return ctx
}

func deploymentReadbackResponses() []kubernetesHTTPResponse {
	deployment := `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"namespace":"prod","uid":"deployment-uid","name":"support","resourceVersion":"19","generation":2},"spec":{"replicas":3},"status":{"observedGeneration":2}}`
	replicaSets := `{"apiVersion":"apps/v1","kind":"ReplicaSetList","metadata":{"resourceVersion":"20"},"items":[{"metadata":{"namespace":"prod","uid":"rs-uid","ownerReferences":[{"kind":"Deployment","apiVersion":"apps/v1","uid":"deployment-uid","controller":true}]}}]}`
	firstPod := fixtureReadbackPod(1, "False", strings.Repeat("1", 64))
	secondPod := fixtureReadbackPod(2, "True", strings.Repeat("2", 64))
	thirdPod := fixtureReadbackPod(3, "True", strings.Repeat("2", 64))
	firstPage := `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"21","continue":"next-pods"},"items":[` + firstPod + `]}`
	secondPage := `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"21"},"items":[` + secondPod + `,` + thirdPod + `]}`
	endpoints := `{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSliceList","metadata":{"resourceVersion":"22"},"items":[{"metadata":{"namespace":"prod","uid":"slice-uid","labels":{"kubernetes.io/service-name":"support"},"ownerReferences":[{"kind":"Service","apiVersion":"v1","uid":"service-uid","controller":true}]},"endpoints":[{"conditions":{"ready":false,"serving":true,"terminating":true},"targetRef":{"kind":"Pod","namespace":"prod","uid":"pod-1"}}]}]}`
	service := `{"apiVersion":"v1","kind":"Service","metadata":{"namespace":"prod","uid":"service-uid","name":"support","resourceVersion":"9"}}`
	response := make([]kubernetesHTTPResponse, 0, 7)
	for _, body := range []string{deployment, replicaSets, firstPage, secondPage, endpoints, deployment, service} {
		response = append(response, kubernetesHTTPResponse{status: http.StatusOK, body: body})
	}
	return response
}

func fixtureReadbackPod(index int, ready, digest string) string {
	return fmt.Sprintf(`{"metadata":{"namespace":"prod","uid":"pod-%d","ownerReferences":[{"kind":"ReplicaSet","apiVersion":"apps/v1","uid":"rs-uid","controller":true}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"%s"}],"containerStatuses":[{"name":"api","imageID":"docker-pullable://ecr.example/support@sha256:%s"}]}}`, index, ready, digest)
}
