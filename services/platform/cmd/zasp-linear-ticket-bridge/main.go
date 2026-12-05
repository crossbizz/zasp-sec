package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/lineartracker"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type settings struct {
	OrganizationID           string `json:"organization_id"`
	WorkspaceID              string `json:"workspace_id"`
	EnvironmentID            string `json:"environment_id"`
	ProductOrigin            string `json:"product_origin"`
	LinearWorkspace          string `json:"linear_workspace"`
	LinearOrganizationID     string `json:"linear_organization_id"`
	LinearTeamID             string `json:"linear_team_id"`
	LinearProjectID          string `json:"linear_project_id"`
	LinearAssigneeID         string `json:"linear_assignee_id"`
	LinearAccessTokenFile    string `json:"linear_access_token_file"`
	LinearWebhookSecretFile  string `json:"linear_webhook_secret_file"`
	ProductWebhookSecretFile string `json:"product_webhook_secret_file"`
	ReconciliationDirectory  string `json:"reconciliation_directory,omitempty"`
}

func main() {
	configFile := flag.String("config", "", "path to the Linear ticket bridge configuration")
	port := flag.Int("port", 8088, "loopback HTTP port behind the HTTPS reverse proxy")
	flag.Parse()
	if flag.NArg() != 0 || *port < 1024 || *port > 65535 {
		log.Fatal("invalid bridge arguments")
	}
	config, err := load(*configFile)
	if err != nil {
		log.Fatal("bridge configuration unavailable")
	}
	handler, err := lineartracker.New(config)
	clear(config.LinearWebhookSecret)
	clear(config.ProductWebhookSecret)
	if err != nil {
		log.Fatal("bridge configuration rejected")
	}
	server := &http.Server{
		Addr: "127.0.0.1:" + strconv.Itoa(*port), Handler: handler, MaxHeaderBytes: 8 << 10,
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 20 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if config.ReconciliationDirectory != "" {
		reconciler, ok := handler.(lineartracker.Reconciler)
		if !ok {
			log.Fatal("bridge reconciliation unavailable")
		}
		go runReconciliation(ctx, reconciler)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServe() }()
	select {
	case err := <-stopped:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatal("bridge listener failed")
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			log.Fatal("bridge shutdown failed")
		}
	}
}

func runReconciliation(ctx context.Context, reconciler lineartracker.Reconciler) {
	next := time.NewTicker(time.Minute)
	defer next.Stop()
	for ctx.Err() == nil {
		bounded, cancel := context.WithTimeout(ctx, 45*time.Second)
		err := reconciler.Reconcile(bounded)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Print("Linear ticket reconciliation could not complete")
		}
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		}
	}
}

func load(path string) (lineartracker.Config, error) {
	file, err := readFile(path, 8<<10)
	if err != nil {
		return lineartracker.Config{}, err
	}
	var values settings
	decoder := json.NewDecoder(bytes.NewReader(file))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&values) != nil || decoder.Decode(new(any)) != io.EOF {
		return lineartracker.Config{}, lineartracker.ErrConfig
	}
	organization, err := domain.ParseProductID(values.OrganizationID)
	if err != nil {
		return lineartracker.Config{}, err
	}
	workspace, err := domain.ParseProductID(values.WorkspaceID)
	if err != nil {
		return lineartracker.Config{}, err
	}
	environment, err := domain.ParseProductID(values.EnvironmentID)
	if err != nil {
		return lineartracker.Config{}, err
	}
	scope, err := domain.NewScope(organization, workspace, environment)
	if err != nil {
		return lineartracker.Config{}, err
	}
	token, err := readFile(values.LinearAccessTokenFile, 4096)
	if err != nil {
		return lineartracker.Config{}, err
	}
	defer clear(token)
	providerSecret, err := readFile(values.LinearWebhookSecretFile, 4096)
	if err != nil {
		return lineartracker.Config{}, err
	}
	productSecret, err := readFile(values.ProductWebhookSecretFile, 4096)
	if err != nil {
		clear(providerSecret)
		return lineartracker.Config{}, err
	}
	return lineartracker.Config{
		Scope: scope, ProductOrigin: values.ProductOrigin, LinearWorkspace: values.LinearWorkspace,
		LinearOrganizationID: values.LinearOrganizationID, LinearTeamID: values.LinearTeamID, LinearProjectID: values.LinearProjectID,
		LinearAssigneeID: values.LinearAssigneeID, LinearAccessToken: string(bytes.TrimRight(token, "\r\n")),
		LinearWebhookSecret: providerSecret, ProductWebhookSecret: productSecret, ReconciliationDirectory: values.ReconciliationDirectory,
	}, nil
}

func readFile(path string, maximum int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maximum {
		return nil, lineartracker.ErrConfig
	}
	value, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(value)) > maximum {
		clear(value)
		return nil, lineartracker.ErrConfig
	}
	return value, nil
}
