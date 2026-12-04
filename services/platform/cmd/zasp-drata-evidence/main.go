package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/cmd/internal/periodsnapshot"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	drataHost = "https://public-api.drata.com"
	apiOrigin = drataHost + "/public/v2"
	framework = "soc2_security"
	control   = "soc2_security-findings"
	purpose   = "assessment_coverage_for_finding_review"
)

var (
	errSnapshot = errors.New("restore current Zasp access to the original unexpired snapshot for the configured Environment, actor and control")
	errMapping  = errors.New("restore the approved Drata workspace, control, monitored test, connection and resource mapping")
	errGrant    = errors.New("restore the approved Drata grant and retry the original Zasp export")
	errReceipt  = errors.New("Drata record acknowledgement unavailable or invalid; retry the original Zasp export")
	recordUUID  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type config struct {
	Organization       string `json:"organization_id"`
	Workspace          string `json:"workspace_id"`
	Environment        string `json:"environment_id"`
	Actor              string `json:"export_actor"`
	ProductOrigin      string `json:"product_origin"`
	ProductSessionFile string `json:"product_session_file"`
	DrataWorkspace     int64  `json:"drata_workspace_id"`
	DrataControl       int64  `json:"drata_control_id"`
	DrataTest          int64  `json:"drata_test_id"`
	Connection         int64  `json:"drata_connection_id"`
	Resource           int64  `json:"drata_resource_id"`
	TokenFile          string `json:"drata_token_file"`
}

type counts struct {
	Eligible   int64 `json:"eligible_assets"`
	Assessed   int64 `json:"assessed_assets"`
	Unknown    int64 `json:"unknown_assets"`
	Exceptions int64 `json:"scoped_exceptions"`
}

type snapshot struct {
	Schema       string    `json:"schema"`
	ID           string    `json:"id"`
	Organization string    `json:"organization_id"`
	Workspace    string    `json:"workspace_id"`
	Environment  string    `json:"environment_id"`
	Actor        string    `json:"export_actor"`
	Start        time.Time `json:"period_start"`
	End          time.Time `json:"period_end"`
	Captured     time.Time `json:"captured_at"`
	Expires      time.Time `json:"expires_at"`
	Control      struct {
		Framework string    `json:"framework"`
		ID        string    `json:"control_id"`
		Purpose   string    `json:"evidence_scope"`
		AsOf      time.Time `json:"as_of"`
	} `json:"control_review"`
	counts
}

type evidence struct {
	ID       string    `json:"id"`
	Schema   string    `json:"schema"`
	Control  string    `json:"control_id"`
	Purpose  string    `json:"evidence_scope"`
	Start    time.Time `json:"period_start"`
	End      time.Time `json:"period_end"`
	Captured time.Time `json:"captured_at"`
	counts
}

type receipt struct {
	Snapshot  string    `json:"snapshot_id"`
	Start     time.Time `json:"period_start"`
	End       time.Time `json:"period_end"`
	Workspace int64     `json:"drata_workspace_id"`
	Control   int64     `json:"drata_control_id"`
	Test      int64     `json:"drata_test_id"`
	Record    string    `json:"drata_record_id"`
}

type drata struct {
	config
	token  string
	client *http.Client
	source periodsnapshot.Source
}

func main() {
	path := flag.String("config", "", "approved Zasp scope and session, Drata mapping and token file")
	export := flag.String("snapshot-id", "", "authorized Zasp Code-to-cloud period evidence snapshot ID")
	flag.Parse()
	if _, err := domain.ParseProductID(*export); flag.NArg() != 0 || err != nil {
		log.Fatal("a valid period evidence snapshot ID is required")
	}
	var settings config
	if decodeFile(*path, 8192, &settings) != nil || !settings.valid() {
		log.Fatal(errMapping)
	}
	token, err := readFile(settings.TokenFile, 4096)
	if err != nil {
		log.Fatal(errGrant)
	}
	secret := strings.TrimSpace(string(token))
	clear(token)
	if len(secret) < 16 || strings.ContainsAny(secret, " \t\r\n") {
		log.Fatal(errGrant)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{
		Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	source, err := settings.snapshotSource(client)
	if err != nil {
		log.Fatal(errSnapshot)
	}
	defer source.Close()
	publisher := drata{config: settings, token: secret, client: client, source: source}
	result, err := publisher.publish(context.Background(), *export, time.Now())
	if err != nil {
		log.Fatal(err)
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		log.Fatal(errReceipt)
	}
}

func (c config) valid() bool {
	for _, value := range []string{c.Organization, c.Workspace, c.Environment, c.Actor} {
		if _, err := domain.ParseProductID(value); err != nil {
			return false
		}
	}
	return c.DrataWorkspace > 0 && c.DrataControl > 0 && c.DrataTest > 0 && c.Connection > 0 && c.Resource > 0
}

func (c config) snapshotSource(client *http.Client) (periodsnapshot.Source, error) {
	organization, orgErr := domain.ParseProductID(c.Organization)
	workspace, workErr := domain.ParseProductID(c.Workspace)
	environment, envErr := domain.ParseProductID(c.Environment)
	scope, err := domain.NewScope(organization, workspace, environment)
	if orgErr != nil || workErr != nil || envErr != nil || err != nil || c.ProductOrigin == drataHost {
		return periodsnapshot.Source{}, errSnapshot
	}
	return periodsnapshot.Open(c.ProductOrigin, c.Actor, c.ProductSessionFile, scope, client)
}

func (d drata) publish(ctx context.Context, id string, now time.Time) (receipt, error) {
	if !d.valid() {
		return receipt{}, errMapping
	}
	raw, err := d.source.Read(ctx, id)
	if err != nil {
		return receipt{}, errSnapshot
	}
	defer clear(raw)
	var s snapshot
	if json.Unmarshal(raw, &s) != nil || s.Start.IsZero() || !s.End.After(s.Start) || s.End.Sub(s.Start) > 366*24*time.Hour ||
		s.Captured.Before(s.End) || s.Captured.After(now) || !s.Expires.After(now) || s.Expires.Sub(s.Captured) != 7*24*time.Hour ||
		s.Control.Framework != framework || s.Control.ID != control || s.Control.Purpose != purpose || !s.Control.AsOf.Equal(s.End) ||
		s.Eligible < 0 || s.Eligible > 1000 || s.Assessed < 0 || s.Assessed > s.Eligible || s.Unknown != s.Eligible-s.Assessed ||
		s.Exceptions < 0 || s.Exceptions > 2000 {
		return receipt{}, errSnapshot
	}
	base := fmt.Sprintf("/custom-connections/%d", d.Connection)
	if err := d.validateMapping(ctx, base); err != nil {
		return receipt{}, err
	}
	digest := sha256.Sum256([]byte(fmt.Sprintf("zasp.control-period.v1\x00%s\x00%s\x00%s\x00%s\x00%d/%d/%d/%d/%d",
		s.Organization, s.Workspace, s.Environment, s.ID, d.DrataWorkspace, d.DrataControl, d.DrataTest, d.Connection, d.Resource)))
	value := evidence{
		ID: hex.EncodeToString(digest[:]), Schema: "zasp.control-period.v1", Control: control, Purpose: purpose,
		Start: s.Start.UTC(), End: s.End.UTC(), Captured: s.Captured.UTC(), counts: s.counts,
	}
	body, err := json.Marshal(struct {
		Data evidence `json:"data"`
	}{Data: value})
	if err != nil {
		return receipt{}, errReceipt
	}
	var response struct {
		ID     string   `json:"id"`
		Status int      `json:"statusCode"`
		Data   evidence `json:"data"`
	}
	// The mapping checks are separate provider reads. Revalidate the exact export after them, before the write.
	current, err := d.source.Read(ctx, id)
	defer clear(current)
	if err != nil || !bytes.Equal(current, raw) {
		return receipt{}, errSnapshot
	}
	status, err := d.request(ctx, http.MethodPost, fmt.Sprintf("%s/resources/%d/records", base, d.Resource), body, &response)
	if err != nil {
		return receipt{}, err
	}
	if !recordUUID.MatchString(response.ID) || response.Status != status || response.Data != value {
		return receipt{}, errReceipt
	}
	return receipt{Snapshot: s.ID, Start: value.Start, End: value.End, Workspace: d.DrataWorkspace, Control: d.DrataControl, Test: d.DrataTest, Record: response.ID}, nil
}

func (d drata) validateMapping(ctx context.Context, base string) error {
	type providerID struct {
		ID int64 `json:"id"`
	}
	var connection struct {
		ID         int64        `json:"id"`
		Types      []string     `json:"providerTypes"`
		Resources  []providerID `json:"customResources"`
		Workspaces []providerID `json:"workspaces"`
	}
	_, err := d.request(ctx, http.MethodGet, base+"?expand%5B%5D=customResources&expand%5B%5D=workspaces", nil, &connection)
	if err != nil {
		return err
	}
	if connection.ID != d.Connection || !slices.Equal(connection.Types, []string{"CUSTOM"}) ||
		!slices.Equal(connection.Workspaces, []providerID{{ID: d.DrataWorkspace}}) ||
		!slices.Equal(connection.Resources, []providerID{{ID: d.Resource}}) {
		return errMapping
	}
	var test struct {
		ID       int64        `json:"testId"`
		Type     string       `json:"testSource"`
		Status   string       `json:"checkStatus"`
		Draft    bool         `json:"draft"`
		Controls []providerID `json:"controls"`
	}
	path := fmt.Sprintf("/workspaces/%d/monitoring-tests/%d?expand%%5B%%5D=controls", d.DrataWorkspace, d.DrataTest)
	_, err = d.request(ctx, http.MethodGet, path, nil, &test)
	if err != nil {
		return err
	}
	if test.ID != d.DrataTest || test.Type != "CUSTOM" || test.Status != "ENABLED" || test.Draft ||
		!slices.Equal(test.Controls, []providerID{{ID: d.DrataControl}}) {
		return errMapping
	}
	return nil
}

func (d drata) request(ctx context.Context, method, path string, body []byte, destination any) (int, error) {
	request, err := http.NewRequestWithContext(ctx, method, apiOrigin+path, bytes.NewReader(body))
	if err != nil {
		return 0, errReceipt
	}
	request.Header.Set("Authorization", "Bearer "+d.token)
	request.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := d.client.Do(request)
	if err != nil {
		return 0, errReceipt
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusCreated:
		const maxSize = 1 << 20
		raw, err := io.ReadAll(io.LimitReader(response.Body, maxSize+1))
		if err != nil || len(raw) > maxSize || json.Unmarshal(raw, destination) != nil {
			return 0, errReceipt
		}
		return response.StatusCode, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return 0, errGrant
	case http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity:
		return 0, errMapping
	default:
		return 0, errReceipt
	}
}

func readFile(path string, maxSize int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil || int64(len(raw)) > maxSize {
		return nil, errors.New("invalid file")
	}
	return raw, nil
}

func decodeFile(path string, maxSize int64, destination any) error {
	raw, err := readFile(path, maxSize)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	defer clear(raw)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid JSON")
	}
	return nil
}
