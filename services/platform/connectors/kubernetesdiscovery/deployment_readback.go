package kubernetesdiscovery

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/internal/providercollection"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const rolloutPageLimit = 10

var pullableImageIDPattern = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._:/-]*)@(sha256:[0-9a-f]{64})$`)

type DeploymentReadbackRequest struct {
	Scope                                    domain.Scope
	EffectID                                 string
	Namespace, DeploymentName, DeploymentUID string
	ServiceName, ServiceUID, ContainerName   string
}

// DeploymentReadback contains Kubernetes facts, including reported image IDs.
// The registry reader must independently confirm each digest's manifest and
// assessment. Endpoint readiness does not measure actual traffic.
type DeploymentReadback struct {
	DeploymentUID, ServiceUID, ContainerName string
	ObservedAt                               time.Time
	ExpectedReplicas                         int
	Instances                                []deploymentverification.Instance
}

// DeploymentReadbackPermission names the exact missing Kubernetes RBAC rule.
type DeploymentReadbackPermission struct {
	Verb, Resource string
	cause          error
}

func (permission *DeploymentReadbackPermission) Error() string {
	return "Kubernetes deployment read requires permission to " + permission.Verb + " " + permission.Resource
}

func (permission *DeploymentReadbackPermission) Unwrap() error { return permission.cause }

func readbackPermission(err error, verb, resource string) error {
	var failure *collection.Failure
	if errors.As(err, &failure) && failure != nil && failure.Code() == collection.FailureDenied {
		return &DeploymentReadbackPermission{Verb: verb, Resource: resource, cause: err}
	}
	return err
}

type rolloutResource struct {
	APIVersion, Kind string
	Metadata         struct {
		UID, Name, Namespace, ResourceVersion string
		Generation                            int64
		Owners                                []struct {
			APIVersion, Kind, UID string
			Controller            bool
		} `json:"ownerReferences"`
		Labels map[string]string
	}
	Spec   struct{ Replicas *int }
	Status struct {
		ObservedGeneration int64
		Phase              string
		Conditions         []struct{ Type, Status string }
		ContainerStatuses  []struct{ Name, ImageID string }
	}
	Endpoints []struct {
		Conditions struct{ Ready, Serving, Terminating *bool }
		Target     *struct{ Kind, UID, Namespace string } `json:"targetRef"`
	}
}

type rolloutResourceList struct {
	APIVersion, Kind string
	Metadata         struct{ Continue, ResourceVersion string }
	Items            []rolloutResource
}

func (api *KubernetesCollectionAPI) ReadDeployment(ctx context.Context, credential []byte, target DeploymentReadbackRequest) (DeploymentReadback, error) {
	if api == nil || api.client == nil || !validKubernetesCollectionCredential(credential) ||
		!kubernetesNamePattern.MatchString(target.Namespace) || !kubernetesNamePattern.MatchString(target.DeploymentName) ||
		!kubernetesNamePattern.MatchString(target.ServiceName) || !kubernetesNamePattern.MatchString(target.ContainerName) ||
		!kubernetesUIDPattern.MatchString(target.DeploymentUID) || !kubernetesUIDPattern.MatchString(target.ServiceUID) {
		return DeploymentReadback{}, ErrInvalid
	}
	if err := collection.RequireScopedProductEffect(ctx, target.EffectID, target.Scope); err != nil {
		return DeploymentReadback{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, api.timeout)
	defer cancel()
	namespace := "/namespaces/" + target.Namespace
	appsPath := "/apis/apps/v1" + namespace
	corePath := "/api/v1" + namespace
	deploymentPath := appsPath + "/deployments/" + target.DeploymentName
	var deployment rolloutResource
	if err := api.readRolloutResource(bounded, credential, deploymentPath, nil, &deployment); err != nil {
		return DeploymentReadback{}, readbackPermission(err, "get", "deployments.apps")
	}
	if deployment.APIVersion != "apps/v1" || deployment.Kind != "Deployment" || deployment.Metadata.UID != target.DeploymentUID ||
		deployment.Metadata.Namespace != target.Namespace || deployment.Metadata.Name != target.DeploymentName || deployment.Metadata.ResourceVersion == "" ||
		deployment.Metadata.Generation < 1 || deployment.Status.ObservedGeneration != deployment.Metadata.Generation ||
		deployment.Spec.Replicas == nil || *deployment.Spec.Replicas < 0 || *deployment.Spec.Replicas > 10_000 {
		return DeploymentReadback{}, providercollection.StableProviderFailure(collection.FailureMalformed)
	}

	replicaSets, err := api.readRolloutList(bounded, credential, appsPath+"/replicasets", "apps/v1", "ReplicaSet", target.Namespace, "")
	if err != nil {
		return DeploymentReadback{}, readbackPermission(err, "list", "replicasets.apps")
	}
	replicaSetIDs := make(map[string]bool)
	for _, replicaSet := range replicaSets {
		if replicaSet.controlledBy("apps/v1", "Deployment", target.DeploymentUID) {
			replicaSetIDs[replicaSet.Metadata.UID] = true
		}
	}

	pods, err := api.readRolloutList(bounded, credential, corePath+"/pods", "v1", "Pod", target.Namespace, "")
	if err != nil {
		return DeploymentReadback{}, readbackPermission(err, "list", "pods")
	}
	instances := make(map[string]deploymentverification.Instance)
	for _, pod := range pods {
		for _, owner := range pod.Metadata.Owners {
			if owner.Controller && owner.APIVersion == "apps/v1" && owner.Kind == "ReplicaSet" && replicaSetIDs[owner.UID] {
				digest, repository, single := pod.containerImage(target.ContainerName)
				if !single {
					return DeploymentReadback{}, providercollection.StableProviderFailure(collection.FailureMalformed)
				}
				instances[pod.Metadata.UID] = deploymentverification.Instance{
					UID: pod.Metadata.UID, Digest: digest, Eligible: pod.readyPod(), ImageRepository: repository,
				}
				break
			}
		}
	}

	slicesPath := "/apis/discovery.k8s.io/v1" + namespace + "/endpointslices"
	slices, err := api.readRolloutList(bounded, credential, slicesPath, "discovery.k8s.io/v1", "EndpointSlice", target.Namespace, "kubernetes.io/service-name="+target.ServiceName)
	if err != nil {
		return DeploymentReadback{}, readbackPermission(err, "list", "endpointslices.discovery.k8s.io")
	}
	if len(slices) == 0 && *deployment.Spec.Replicas > 0 {
		return DeploymentReadback{}, providercollection.StableProviderFailure(collection.FailureRetryable)
	}
	for _, slice := range slices {
		if slice.Metadata.Labels["kubernetes.io/service-name"] != target.ServiceName || !slice.controlledBy("v1", "Service", target.ServiceUID) {
			return DeploymentReadback{}, providercollection.StableProviderFailure(collection.FailureMalformed)
		}
		for _, endpoint := range slice.Endpoints {
			condition := endpoint.Conditions
			if condition.Ready != nil && !*condition.Ready && !trueCondition(condition.Serving) && !trueCondition(condition.Terminating) {
				continue
			}
			if endpoint.Target == nil || endpoint.Target.Kind != "Pod" || (endpoint.Target.Namespace != "" && endpoint.Target.Namespace != target.Namespace) {
				return DeploymentReadback{}, providercollection.StableProviderFailure(collection.FailureMalformed)
			}
			instance, exists := instances[endpoint.Target.UID]
			if !exists {
				return DeploymentReadback{}, providercollection.StableProviderFailure(collection.FailureRetryable)
			}
			instance.Eligible = true
			instances[endpoint.Target.UID] = instance
		}
	}

	var current rolloutResource
	if err := api.readRolloutResource(bounded, credential, deploymentPath, nil, &current); err != nil {
		return DeploymentReadback{}, readbackPermission(err, "get", "deployments.apps")
	}
	if current.APIVersion != "apps/v1" || current.Kind != "Deployment" || current.Metadata.UID != deployment.Metadata.UID ||
		current.Metadata.Name != target.DeploymentName || current.Metadata.Namespace != target.Namespace || current.Metadata.ResourceVersion != deployment.Metadata.ResourceVersion {
		return DeploymentReadback{}, providercollection.StableProviderFailure(collection.FailureRetryable)
	}
	var service rolloutResource
	if err := api.readRolloutResource(bounded, credential, corePath+"/services/"+target.ServiceName, nil, &service); err != nil {
		return DeploymentReadback{}, readbackPermission(err, "get", "services")
	}
	if service.APIVersion != "v1" || service.Kind != "Service" || service.Metadata.Namespace != target.Namespace ||
		service.Metadata.Name != target.ServiceName || service.Metadata.UID != target.ServiceUID {
		return DeploymentReadback{}, providercollection.StableProviderFailure(collection.FailureRetryable)
	}
	if err := collection.CheckEffectBoundary(bounded); err != nil {
		return DeploymentReadback{}, err
	}

	result := DeploymentReadback{
		DeploymentUID: deployment.Metadata.UID, ServiceUID: service.Metadata.UID, ContainerName: target.ContainerName,
		ObservedAt: api.clock().UTC(), ExpectedReplicas: *deployment.Spec.Replicas, Instances: make([]deploymentverification.Instance, 0, len(instances)),
	}
	for _, instance := range instances {
		result.Instances = append(result.Instances, instance)
	}
	sort.Slice(result.Instances, func(left, right int) bool { return result.Instances[left].UID < result.Instances[right].UID })
	return result, nil
}

func (resource rolloutResource) controlledBy(version, kind, uid string) bool {
	for _, owner := range resource.Metadata.Owners {
		if owner.Controller && owner.APIVersion == version && owner.Kind == kind && owner.UID == uid {
			return true
		}
	}
	return false
}

func (resource rolloutResource) readyPod() bool {
	if resource.Status.Phase != "Running" {
		return false
	}
	for _, condition := range resource.Status.Conditions {
		if condition.Type == "Ready" && condition.Status == "True" {
			return true
		}
	}
	return false
}

func (resource rolloutResource) containerImage(container string) (string, string, bool) {
	var digest, repository string
	found := false
	for _, status := range resource.Status.ContainerStatuses {
		if status.Name != container {
			continue
		}
		if found {
			return "", "", false
		}
		found = true
		match := pullableImageIDPattern.FindStringSubmatch(strings.TrimPrefix(status.ImageID, "docker-pullable://"))
		if match != nil && !strings.Contains(match[1], "://") {
			digest = match[2]
			if len(match[1]) <= 320 {
				repository = match[1]
			}
		}
	}
	return digest, repository, true
}

func trueCondition(condition *bool) bool { return condition != nil && *condition }

func (api *KubernetesCollectionAPI) readRolloutList(ctx context.Context, credential []byte, path, version, kind, namespace, selector string) ([]rolloutResource, error) {
	query := url.Values{"limit": {"100"}}
	if selector != "" {
		query.Set("labelSelector", selector)
	}
	items := make([]rolloutResource, 0)
	seenUIDs := make(map[string]struct{})
	seenContinuations := make(map[string]struct{})
	var resourceVersion string
	for page := 0; page < rolloutPageLimit; page++ {
		var list rolloutResourceList
		if err := api.readRolloutResource(ctx, credential, path, query, &list); err != nil {
			return nil, err
		}
		if list.APIVersion != version || list.Kind != kind+"List" || list.Items == nil || len(list.Items) > 100 || list.Metadata.ResourceVersion == "" ||
			(page > 0 && list.Metadata.ResourceVersion != resourceVersion) {
			return nil, providercollection.StableProviderFailure(collection.FailureMalformed)
		}
		resourceVersion = list.Metadata.ResourceVersion
		for _, item := range list.Items {
			if item.Metadata.Namespace != namespace || !kubernetesUIDPattern.MatchString(item.Metadata.UID) {
				return nil, providercollection.StableProviderFailure(collection.FailureMalformed)
			}
			if _, exists := seenUIDs[item.Metadata.UID]; exists {
				return nil, providercollection.StableProviderFailure(collection.FailureMalformed)
			}
			seenUIDs[item.Metadata.UID] = struct{}{}
			items = append(items, item)
		}
		continuation := list.Metadata.Continue
		if continuation == "" {
			return items, nil
		}
		if _, exists := seenContinuations[continuation]; exists || !validKubernetesContinuation(continuation) {
			return nil, providercollection.StableProviderFailure(collection.FailureMalformed)
		}
		seenContinuations[continuation] = struct{}{}
		query.Set("continue", continuation)
	}
	return nil, providercollection.StableProviderFailure(collection.FailureRetryable)
}

func (api *KubernetesCollectionAPI) readRolloutResource(ctx context.Context, credential []byte, path string, query url.Values, destination any) error {
	uri := api.endpoint + path
	if len(query) > 0 {
		uri += "?" + query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return ErrInvalid
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+string(credential))
	request.Close = true
	response, err := doKubernetesCollectionRequest(api.client, request)
	if err != nil || ctx.Err() != nil || response == nil {
		closeKubernetesResponse(response)
		return providercollection.ClassifyProviderError(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return providercollection.ClassifyProviderHTTPFailure(ctx, nil, response.StatusCode, response.Header.Get("Retry-After"), api.clock().UTC())
	}
	body, ok := readKubernetesCollectionBody(response.Body, 2<<20)
	if !ok || !decodeKubernetesCollectionResponse(body, destination) {
		return providercollection.StableProviderFailure(collection.FailureMalformed)
	}
	return nil
}
