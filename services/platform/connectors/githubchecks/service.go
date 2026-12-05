package githubchecks

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
)

// CredentialBroker uses separate credentials for each requested operation.
type CredentialBroker interface {
	WithCredential(context.Context, Binding, Capability, func(Credential) error) error
}

type NPMLockAssessor interface {
	AssessSelectedNPMLock(context.Context, []byte, githubdiscovery.SelectedRepositoryAssessment, func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error, githubdiscovery.NPMAdvisorySnapshot) (githubdiscovery.NPMAssessment, error)
}

type ServiceConfig struct {
	Client          *Client
	Assessor        NPMLockAssessor
	Advisories      githubdiscovery.NPMAdvisorySnapshot
	Broker          CredentialBroker
	Current         CurrentAuthority
	Journal         PublicationJournal
	AnalysisTimeout time.Duration
}

type Service struct{ config ServiceConfig }

func NewService(config ServiceConfig) (*Service, error) {
	if config.Client == nil || config.Assessor == nil || config.Advisories == nil || config.Broker == nil || config.Current == nil || config.Journal == nil ||
		config.AnalysisTimeout < 100*time.Millisecond || config.AnalysisTimeout > 2*time.Minute {
		return nil, ErrInvalid
	}
	return &Service{config: config}, nil
}

// Request reflects an authenticated pull webhook and saved product branch settings.
// The requested SHA from the event is always confirmed with live provider reads.
type Request struct {
	Binding            Binding
	Number             int64
	ExpectedHeadSHA    string
	ExpectedBaseBranch string
	RequiredBranches   []string
}

type Result struct {
	Pull            PullRequest
	Comparison      Comparison
	Enforcement     Enforcement
	Receipt         *CheckReceipt
	RequiredReceipt *CheckReceipt
}

func (service *Service) Run(ctx context.Context, request Request) (Result, error) {
	result := Result{Comparison: Comparison{Coverage: "partial", Reason: "pull_request_access_unverified", New: []Introduction{}}, Enforcement: EnforcementUnverified}
	if service == nil || ctx == nil || ctx.Err() != nil || !request.Binding.valid() || !validID(request.Number) || !gitSHA.MatchString(request.ExpectedHeadSHA) || !validBranch(request.ExpectedBaseBranch) ||
		!validRequiredBranches(request.RequiredBranches) {
		return result, ErrInvalid
	}
	config, binding := service.config, request.Binding
	if err := config.Current(ctx, binding, PullRead); err != nil {
		return result, ErrDenied
	}
	if err := config.Broker.WithCredential(ctx, binding, PullRead, func(read Credential) error {
		initial, err := config.Client.ReadPullRequest(ctx, binding, read, request.Number, config.Current)
		if err != nil {
			return err
		}
		result.Pull = initial
		if initial.HeadSHA != request.ExpectedHeadSHA || initial.BaseBranch != request.ExpectedBaseBranch {
			return ErrRevisionChanged
		}
		result.Comparison = service.compare(ctx, binding, read, initial)
		result.Enforcement = service.readEnforcement(ctx, binding, initial.BaseBranch, slices.Contains(request.RequiredBranches, initial.BaseBranch))
		// Check publication must use the newest verified base and head.
		confirmed, err := config.Client.ReadPullRequest(ctx, binding, read, request.Number, config.Current)
		if err != nil {
			return err
		}
		if confirmed != initial {
			return ErrRevisionChanged
		}
		return nil
	}); err != nil {
		reason := "pull_request_access_unverified"
		if errors.Is(err, ErrRevisionChanged) {
			reason = "pull_request_revision_changed"
		}
		result.Comparison = Comparison{Coverage: "partial", Reason: reason, New: []Introduction{}}
		return result, err
	}
	if err := config.Current(ctx, binding, ChecksWrite); err != nil {
		return result, ErrDenied
	}
	err := config.Broker.WithCredential(ctx, binding, ChecksWrite, func(writer Credential) error {
		receipt, err := config.Client.publish(ctx, binding, writer, result.Pull, result.Comparison, EnforcementAdvisory, config.Current, config.Journal)
		if err == nil {
			result.Receipt = &receipt
		}
		if result.Enforcement != EnforcementRequired {
			return err
		}
		required, requiredErr := config.Client.publish(ctx, binding, writer, result.Pull, result.Comparison, EnforcementRequired, config.Current, config.Journal)
		if requiredErr == nil {
			result.RequiredReceipt = &required
		}
		return errors.Join(err, requiredErr)
	})
	return result, err
}

func (service *Service) readEnforcement(ctx context.Context, binding Binding, target string, required bool) Enforcement {
	if !required {
		return EnforcementAdvisory
	}
	config := service.config
	enforcement := EnforcementUnverified
	if config.Current(ctx, binding, RulesRead) == nil {
		if err := config.Broker.WithCredential(ctx, binding, RulesRead, func(rules Credential) error {
			enforcement = config.Client.ReadEnforcement(ctx, binding, rules, target, true, config.Current)
			return nil
		}); err != nil {
			return EnforcementUnverified
		}
	}
	return enforcement
}

func validRequiredBranches(branches []string) bool {
	return len(branches) <= 16 && !slices.ContainsFunc(branches, func(branch string) bool { return !validBranch(branch) })
}

func (service *Service) compare(ctx context.Context, binding Binding, read Credential, pull PullRequest) Comparison {
	config := service.config
	analysis, cancel := context.WithTimeout(ctx, config.AnalysisTimeout)
	defer cancel()
	assess := func(revision string) githubdiscovery.NPMAssessment {
		target := githubdiscovery.SelectedRepositoryAssessment{
			NPMAssessmentSubject: githubdiscovery.NPMAssessmentSubject{Scope: binding.Scope, RepositoryID: binding.RepositoryID, Revision: revision, LockfilePath: binding.LockfilePath},
			InstallationID:       binding.ReadInstallationID, OwnerID: binding.OwnerID, Owner: binding.Owner, Repository: binding.Repository,
		}
		if analysis.Err() != nil {
			return githubdiscovery.NPMAssessment{}
		}
		assessment, err := config.Assessor.AssessSelectedNPMLock(analysis, read.Token, target, func(ctx context.Context, selection githubdiscovery.SelectedRepositoryAssessment) error {
			if selection != target {
				return ErrDenied
			}
			return config.Client.admit(ctx, binding, read, PullRead, config.Current)
		}, config.Advisories)
		if err != nil {
			return githubdiscovery.NPMAssessment{}
		}
		return assessment
	}
	base, head := assess(pull.BaseSHA), assess(pull.HeadSHA)
	if errors.Is(analysis.Err(), context.DeadlineExceeded) {
		return Comparison{Coverage: "timed_out", Reason: "analysis_deadline", New: []Introduction{}}
	}
	return Compare(binding, pull, base, head)
}
