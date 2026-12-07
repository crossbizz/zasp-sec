// endpoint-mdm-roster runs one complete roster refresh under a scoped login.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
	"github.com/zasp-ai/zasp-sec/services/platform/managedmdm"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimepostgres"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimesecret"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const scopePrefix = "ZASP_ENDPOINT_MDM_ROSTER_"

var (
	errRefresh = errors.New("managed endpoint roster refresh did not complete")
	dnsName    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,123}[a-z0-9]$`)
)

func refresh(ctx context.Context, version func(context.Context) (int64, error),
	read func(context.Context) ([]string, error), apply func(context.Context, int64, []string) error) error {
	before, err := version(ctx)
	if err != nil || before < 0 {
		return errRefresh
	}
	ids, err := read(ctx)
	if err != nil || ids == nil || ctx.Err() != nil {
		return errRefresh
	}
	if err := apply(ctx, before, ids); err != nil {
		return errRefresh
	}
	return nil
}

func run(ctx context.Context, getenv func(string) string) error {
	getenv, err := runtimesecret.FromFiles(getenv, scopePrefix+"DSN", scopePrefix+"CLIENT_SECRET")
	if err != nil {
		return errRefresh
	}
	deployment, tenant, group := getenv(scopePrefix+"DEPLOYMENT"), getenv(scopePrefix+"TENANT"), getenv(scopePrefix+"GROUP")
	clientID, secret := getenv(scopePrefix+"CLIENT_ID"), getenv(scopePrefix+"CLIENT_SECRET")
	if !endpointprotocol.ManagedGroupID(deployment) || clientID == "" || secret == "" {
		return errRefresh
	}

	var origin string
	var snapshot func(context.Context, *http.Client, string, string, string) ([]string, error)
	credentials := clientcredentials.Config{ClientID: clientID, ClientSecret: secret, AuthStyle: oauth2.AuthStyleInParams}
	switch getenv(scopePrefix + "PROVIDER") {
	case "jamf":
		if !dnsName.MatchString(tenant) {
			return errRefresh
		}
		origin = "https://" + tenant
		credentials.TokenURL = origin + "/api/oauth/token"
		snapshot = managedmdm.JamfSmartGroup
	case "intune":
		if !endpointprotocol.ManagedGroupID("pid_" + tenant) {
			return errRefresh
		}
		origin = "https://graph.microsoft.com"
		credentials.TokenURL = "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token"
		credentials.Scopes = []string{origin + "/.default"}
		snapshot = managedmdm.IntuneDirectGroup
	default:
		return errRefresh
	}
	conn, err := runtimepostgres.Connect(ctx, getenv(scopePrefix+"DSN"))
	if err != nil {
		return errRefresh
	}
	defer conn.Close(context.WithoutCancel(ctx))
	version := func(ctx context.Context) (int64, error) {
		var value int64
		err := conn.QueryRow(ctx, `SELECT zasp_authorization80.managed_endpoint_roster_version($1,$2,$3)`, deployment, tenant, group).Scan(&value)
		return value, err
	}
	read := func(ctx context.Context) ([]string, error) {
		client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		token, err := credentials.Token(context.WithValue(ctx, oauth2.HTTPClient, client))
		if err != nil || !token.Valid() || token.Type() != "Bearer" {
			return nil, errRefresh
		}
		return snapshot(ctx, client, origin, group, token.AccessToken)
	}
	apply := func(ctx context.Context, version int64, roster []string) error {
		encoded, err := json.Marshal(roster)
		if err != nil {
			return errRefresh
		}
		var updated *int64
		err = conn.QueryRow(ctx, `SELECT (zasp_authorization80.refresh_managed_endpoint_roster($1,$2,$3,$4,$5::jsonb)->>'roster_version')::bigint`,
			deployment, version, tenant, group, string(encoded)).Scan(&updated)
		if err != nil || updated == nil || *updated != version+1 {
			return errRefresh
		}
		return nil
	}
	return refresh(ctx, version, read, apply)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := run(ctx, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stdout, "Managed endpoint roster refreshed.")
}
