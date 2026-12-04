package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/cmd/internal/periodsnapshot"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type config struct {
	OrganizationID     string `json:"organization_id"`
	WorkspaceID        string `json:"workspace_id"`
	EnvironmentID      string `json:"environment_id"`
	ExportActor        string `json:"export_actor"`
	ProductOrigin      string `json:"product_origin"`
	ProductSessionFile string `json:"product_session_file"`
	Destination        string `json:"destination"`
	SigningKeyFile     string `json:"signing_key_file"`
	ReceiptDir         string `json:"receipt_directory"`
}

func main() {
	settings := flag.String("config", "", "product scope and session, destination, signing key and receipt directory")
	snapshot := flag.String("snapshot-id", "", "authorized Zasp Code-to-cloud period evidence snapshot ID")
	flag.Parse()
	if flag.NArg() != 0 || !isProductID(*snapshot) {
		log.Fatal("a valid period evidence snapshot ID is required")
	}
	p, directory, err := configure(*settings)
	if err != nil {
		log.Fatal("SIEM publisher configuration rejected")
	}
	defer clear(p.Key)
	defer p.Source.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	entries, err := p.currentSnapshot(ctx, *snapshot, time.Now())
	if err != nil {
		log.Fatal("authorized period evidence snapshot unavailable")
	}
	lock, err := lockDirectory(directory)
	if err != nil {
		log.Fatal("private receipt directory unavailable or busy")
	}
	defer lock.Close()
	output := json.NewEncoder(os.Stdout)
	allAcknowledged := true
	for _, entry := range entries {
		if ctx.Err() != nil {
			log.Fatal("SIEM publishing interrupted")
		}
		current, err := p.run(ctx, directory, entry, time.Now())
		if err != nil || output.Encode(current) != nil {
			log.Fatal("receipt could not be read or retained")
		}
		allAcknowledged = allAcknowledged && current.State == "acknowledged"
	}
	if !allAcknowledged {
		log.Fatal("one or more SIEM receipts are pending or failed")
	}
}

func configure(path string) (publisher, string, error) {
	raw, err := readBounded(path, 8<<10)
	if err != nil {
		return publisher{}, "", err
	}
	var c config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || decoder.Decode(new(any)) != io.EOF ||
		!validDestination(c.Destination, c.ProductOrigin) || !filepath.IsAbs(c.ReceiptDir) || !isProductID(c.ExportActor) {
		return publisher{}, "", errInvalid
	}
	organization, orgErr := domain.ParseProductID(c.OrganizationID)
	workspace, workErr := domain.ParseProductID(c.WorkspaceID)
	environment, envErr := domain.ParseProductID(c.EnvironmentID)
	scope, err := domain.NewScope(organization, workspace, environment)
	if orgErr != nil || workErr != nil || envErr != nil || err != nil {
		return publisher{}, "", errInvalid
	}
	key, err := readBounded(c.SigningKeyFile, 4096)
	if err != nil || len(key) < 32 {
		clear(key)
		return publisher{}, "", errInvalid
	}
	standard, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		clear(key)
		return publisher{}, "", errInvalid
	}
	transport := standard.Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	source, err := periodsnapshot.Open(c.ProductOrigin, c.ExportActor, c.ProductSessionFile, scope, client)
	if err != nil {
		clear(key)
		return publisher{}, "", err
	}
	return publisher{Scope: scope, ExportActor: c.ExportActor, Origin: c.ProductOrigin, Destination: c.Destination, Key: key, Client: client, Source: source}, c.ReceiptDir, nil
}

func validDestination(raw, productOrigin string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Port() != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawPath != "" || net.ParseIP(parsed.Hostname()) != nil ||
		!strings.Contains(parsed.Hostname(), ".") || parsed.Hostname() != strings.ToLower(parsed.Hostname()) {
		return false
	}
	return "https://"+parsed.Hostname() != productOrigin && parsed.Path != "" && parsed.Path == filepath.ToSlash(filepath.Clean(parsed.Path))
}

func lockDirectory(directory string) (*os.File, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errInvalid
	}
	file, err := os.OpenFile(filepath.Join(directory, ".publisher.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func (p publisher) run(ctx context.Context, directory string, initial receipt, now time.Time) (receipt, error) {
	if !p.validReceipt(initial) || !eventIDPattern.MatchString(initial.Event.EventID) {
		return receipt{}, errInvalid
	}
	path := filepath.Join(directory, initial.Event.EventID+".json")
	current := initial
	raw, err := readBounded(path, 4096)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := writeReceipt(path, current); err != nil {
			return receipt{}, err
		}
	case err != nil:
		return receipt{}, err
	default:
		if json.Unmarshal(raw, &current) != nil || !p.validReceipt(current) || current.Event != initial.Event || !current.ExpiresAt.Equal(initial.ExpiresAt) {
			return receipt{}, errInvalid
		}
	}
	if current.State == "acknowledged" || current.State == "failed" {
		return current, nil
	}
	if !current.ExpiresAt.After(now) || current.Attempts >= 100 {
		current.State, current.Error = "failed", "delivery_window_closed"
		return current, writeReceipt(path, current)
	}
	if err := p.Source.CheckFinding(ctx, current.Event.FindingID); err != nil {
		current.Error = "source_access_unconfirmed"
		return current, writeReceipt(path, current)
	}
	current.Attempts++
	if err := writeReceipt(path, current); err != nil {
		return receipt{}, err
	}
	current.State, current.Ack, current.Error = p.deliver(ctx, current)
	return current, writeReceipt(path, current)
}

func writeReceipt(path string, current receipt) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".receipt-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(current); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func readBounded(path string, maximum int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maximum {
		return nil, errInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		clear(raw)
		return nil, errInvalid
	}
	return raw, nil
}
