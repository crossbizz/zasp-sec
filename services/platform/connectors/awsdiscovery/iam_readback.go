package awsdiscovery

import (
	"context"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type IAMRoleAttachmentClient interface {
	GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	ListAttachedRolePolicies(context.Context, *iam.ListAttachedRolePoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error)
}

type IAMCallerIdentityClient interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type IAMAttachmentReadRequest struct {
	Role                 deploymentverification.CloudIAMRole
	EffectID             string
	ReaderID, EvidenceID domain.ProductID
	Cursor               uint64
}

// ReadIAMRoleAttachments covers the named managed attachments of one role.
// The caller supplies scoped read clients. IAM authorization can also depend
// on inline policies, session policies, boundaries and organization policies.
func ReadIAMRoleAttachments(ctx context.Context, identity IAMCallerIdentityClient, iamRead IAMRoleAttachmentClient, request IAMAttachmentReadRequest, clock func() time.Time) (deploymentverification.IAMAttachmentSnapshot, error) {
	var snapshot deploymentverification.IAMAttachmentSnapshot
	role := request.Role
	if identity == nil || iamRead == nil || !role.Valid() || request.ReaderID.IsZero() || request.EvidenceID.IsZero() || request.Cursor == 0 || clock == nil {
		return snapshot, ErrDenied
	}
	if err := collection.RequireScopedProductEffect(ctx, request.EffectID, role.Scope); err != nil {
		return snapshot, err
	}
	snapshot = deploymentverification.IAMAttachmentSnapshot{Role: role, Observation: deploymentverification.Observation{
		Scope: role.Scope, ReaderID: request.ReaderID, EvidenceID: request.EvidenceID, Cursor: request.Cursor,
	}}
	result := func(attachments []string, err error) (deploymentverification.IAMAttachmentSnapshot, error) {
		if boundaryErr := collection.CheckEffectBoundary(ctx); boundaryErr != nil {
			return deploymentverification.IAMAttachmentSnapshot{}, boundaryErr
		}
		at := clock().UTC()
		if at.IsZero() {
			return deploymentverification.IAMAttachmentSnapshot{}, ErrDenied
		}
		snapshot.ObservedAt, snapshot.IngestedAt = at, at
		snapshot.Attachments, snapshot.Complete = attachments, err == nil
		return snapshot, err
	}
	caller, err := identity.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}, func(options *sts.Options) { options.Retryer = aws.NopRetryer{} })
	partition := strings.SplitN(role.ARN, ":", 3)[1]
	if err != nil || caller == nil || aws.ToString(caller.Account) != role.AccountID || !strings.HasPrefix(aws.ToString(caller.Arn), "arn:"+partition+":") {
		return result(nil, ErrDenied)
	}
	name := role.ARN[strings.LastIndexByte(role.ARN, '/')+1:]
	if err := confirmReadbackRole(ctx, iamRead, role, name); err != nil {
		return result(nil, err)
	}
	attachments, err := readRoleAttachments(ctx, iamRead, role, name)
	if err != nil {
		return result(nil, err)
	}
	if err := confirmReadbackRole(ctx, iamRead, role, name); err != nil {
		return result(nil, err)
	}
	return result(attachments, nil)
}

func confirmReadbackRole(ctx context.Context, client IAMRoleAttachmentClient, role deploymentverification.CloudIAMRole, name string) error {
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return err
	}
	found, err := client.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)}, func(options *iam.Options) { options.Retryer = aws.NopRetryer{} })
	if err != nil || found == nil || found.Role == nil || aws.ToString(found.Role.RoleName) != name ||
		aws.ToString(found.Role.Arn) != role.ARN || aws.ToString(found.Role.RoleId) != role.RoleID {
		return ErrDenied
	}
	return nil
}

func readRoleAttachments(ctx context.Context, client IAMRoleAttachmentClient, role deploymentverification.CloudIAMRole, name string) ([]string, error) {
	var marker string
	var attachments []string
	markers, policies := map[string]bool{}, map[string]bool{}
	for range 20 {
		if err := collection.CheckEffectBoundary(ctx); err != nil {
			return nil, err
		}
		input := &iam.ListAttachedRolePoliciesInput{RoleName: aws.String(name), MaxItems: aws.Int32(100)}
		if marker != "" {
			input.Marker = aws.String(marker)
		}
		page, err := client.ListAttachedRolePolicies(ctx, input, func(options *iam.Options) { options.Retryer = aws.NopRetryer{} })
		if err != nil || page == nil || len(page.AttachedPolicies) > 100 {
			return nil, ErrDenied
		}
		for _, policy := range page.AttachedPolicies {
			arn := aws.ToString(policy.PolicyArn)
			if !role.AcceptsPolicy(arn) || policies[arn] {
				return nil, ErrDenied
			}
			policies[arn] = true
			attachments = append(attachments, arn)
		}
		if !page.IsTruncated {
			return attachments, nil
		}
		marker = aws.ToString(page.Marker)
		if marker == "" || markers[marker] || len(marker) > 1024 {
			return nil, ErrDenied
		}
		markers[marker] = true
	}
	return nil, ErrDenied
}
