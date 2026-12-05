package githubchecks

import (
	"context"
	"maps"
	"net/http"
	"strconv"
	"time"
)

type SignAppJWT func(context.Context, int64) (string, error)

type AppBroker struct {
	client  *Client
	sign    SignAppJWT
	current CurrentAuthority
}

func NewAppBroker(client *Client, sign SignAppJWT, current CurrentAuthority) (*AppBroker, error) {
	if client == nil || sign == nil || current == nil {
		return nil, ErrInvalid
	}
	return &AppBroker{client: client, sign: sign, current: current}, nil
}

func (broker *AppBroker) WithCredential(ctx context.Context, binding Binding, capability Capability, use func(Credential) error) error {
	permissions := Permissions(capability)
	if broker == nil || ctx == nil || ctx.Err() != nil || !binding.valid() || use == nil || permissions == nil || broker.current(ctx, binding, capability) != nil {
		return ErrDenied
	}
	app, installation := binding.ReadAppID, binding.ReadInstallationID
	if capability == ChecksWrite {
		app, installation = binding.ChecksAppID, binding.ChecksInstallationID
	}
	jwt, err := broker.sign(ctx, app)
	if err != nil || !validBearer([]byte(jwt)) || broker.current(ctx, binding, capability) != nil {
		return ErrDenied
	}
	endpoint := gitHubAPI + "/app/installations/" + strconv.FormatInt(installation, 10)
	var verified struct {
		ID          int64             `json:"id"`
		AppID       int64             `json:"app_id"`
		Target      string            `json:"target_type"`
		SuspendedAt *time.Time        `json:"suspended_at"`
		Permissions map[string]string `json:"permissions"`
		Account     struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"account"`
	}
	if !broker.client.request(ctx, http.MethodGet, endpoint, []byte(jwt), nil, http.StatusOK, &verified) || verified.ID != installation || verified.AppID != app ||
		verified.Target != "Organization" || verified.Account.ID != binding.OwnerID || verified.Account.Type != "Organization" || verified.SuspendedAt != nil ||
		!validInstallationPermissions(binding, app, permissions, verified.Permissions) || broker.current(ctx, binding, capability) != nil {
		return ErrDenied
	}
	request := struct {
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}{RepositoryIDs: []int64{binding.RepositoryID}, Permissions: permissions}
	var minted struct {
		Token        string            `json:"token"`
		ExpiresAt    time.Time         `json:"expires_at"`
		Permissions  map[string]string `json:"permissions"`
		Repositories []struct {
			ID int64 `json:"id"`
		} `json:"repositories"`
	}
	if !broker.client.request(ctx, http.MethodPost, endpoint+"/access_tokens", []byte(jwt), request, http.StatusCreated, &minted) ||
		len(minted.Repositories) != 1 || minted.Repositories[0].ID != binding.RepositoryID {
		return ErrDenied
	}
	secret := []byte(minted.Token)
	defer clear(secret)
	minted.Token = ""
	credential := Credential{Token: secret, Scope: binding.Scope, AppID: app, InstallationID: installation, RepositoryID: binding.RepositoryID,
		Generation: binding.Generation, ExpiresAt: minted.ExpiresAt, Permissions: minted.Permissions}
	if !binding.credentialMatches(credential, capability, broker.client.now()) || broker.current(ctx, binding, capability) != nil {
		return ErrDenied
	}
	return use(credential)
}

func validInstallationPermissions(binding Binding, app int64, requested, granted map[string]string) bool {
	allowed := map[string]string{"metadata": "read"}
	if app == binding.ReadAppID {
		maps.Copy(allowed, Permissions(PullRead))
		maps.Copy(allowed, Permissions(RulesRead))
	}
	if app == binding.ChecksAppID {
		maps.Copy(allowed, Permissions(ChecksWrite))
	}
	for permission, level := range granted {
		if allowed[permission] != level {
			return false
		}
	}
	for permission, level := range requested {
		if granted[permission] != level {
			return false
		}
	}
	return true
}
