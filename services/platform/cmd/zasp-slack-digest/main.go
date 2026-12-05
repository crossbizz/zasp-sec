package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const routeFormat = "zasp.slack-private-digest-route.v1"

type config struct {
	Format             string `json:"format"`
	Organization       string `json:"organization_id"`
	Workspace          string `json:"workspace_id"`
	Environment        string `json:"environment_id"`
	Actor              string `json:"export_actor"`
	ProductOrigin      string `json:"product_origin"`
	ProductSessionFile string `json:"product_session_file"`
	SlackWorkspace     string `json:"slack_workspace_id"`
	SlackChannel       string `json:"slack_channel_id"`
	SlackUser          string `json:"slack_user_id"`
	SlackBot           string `json:"slack_bot_id"`
	SlackTokenFile     string `json:"slack_bot_token_file"`
	Journal            string `json:"receipt_directory"`
}

var (
	hostPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$`)
	sessionPattern    = regexp.MustCompile(`^[A-Za-z0-9_.-]{20,512}$`)
	slackTokenPattern = regexp.MustCompile(`^xoxb-[A-Za-z0-9-]{20,512}$`)
)

func main() {
	routeFile := flag.String("route", "", "private fixed Slack digest destination and product principal configuration")
	snapshot := flag.String("snapshot-id", "", "existing evidence snapshot ID captured by that product principal")
	publish := flag.Bool("publish", false, "authorize this invocation to publish to the configured private Slack route")
	flag.Parse()
	if flag.NArg() != 0 || !*publish || !validID(*snapshot) {
		log.Fatal("an explicit publish invocation, route file and snapshot ID are required")
	}
	p, directory, err := load(*routeFile)
	if err != nil {
		log.Fatal("private digest route configuration rejected")
	}
	defer clear(p.slackToken)
	defer clear(p.productSession)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	bounded, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	r, err := p.publish(bounded, directory, *snapshot)
	if err != nil || json.NewEncoder(os.Stdout).Encode(r) != nil {
		log.Fatal("digest receipt could not be read or retained")
	}
	if r.State != "sent" {
		log.Fatal("digest was not confirmed by Slack")
	}
}

func load(file string) (publisher, string, error) {
	raw, err := privateFile(file, 8<<10)
	if err != nil {
		return publisher{}, "", invalidRoute
	}
	defer clear(raw)
	var c config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || decoder.Decode(new(any)) != io.EOF || c.Format != routeFormat || !validID(c.Actor) || !validOrigin(c.ProductOrigin) ||
		!workspacePattern.MatchString(c.SlackWorkspace) || !channelPattern.MatchString(c.SlackChannel) || !userPattern.MatchString(c.SlackUser) ||
		!botPattern.MatchString(c.SlackBot) || !absolutePath(c.Journal) {
		return publisher{}, "", invalidRoute
	}
	o, _ := domain.ParseProductID(c.Organization)
	w, _ := domain.ParseProductID(c.Workspace)
	e, _ := domain.ParseProductID(c.Environment)
	scope, err := domain.NewScope(o, w, e)
	if err != nil {
		return publisher{}, "", invalidRoute
	}
	session, sessionErr := privateFile(c.ProductSessionFile, 1024)
	token, tokenErr := privateFile(c.SlackTokenFile, 1024)
	if sessionErr != nil || tokenErr != nil || !sessionPattern.Match(bytes.TrimSpace(session)) || !slackTokenPattern.Match(bytes.TrimSpace(token)) {
		clear(session)
		clear(token)
		return publisher{}, "", invalidRoute
	}
	standard, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		clear(session)
		clear(token)
		return publisher{}, "", invalidRoute
	}
	transport := standard.Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return publisher{route: route{Scope: scope, Actor: c.Actor, ProductOrigin: c.ProductOrigin, SlackWorkspace: c.SlackWorkspace,
		SlackChannel: c.SlackChannel, SlackUser: c.SlackUser, SlackBot: c.SlackBot}, productSession: bytes.TrimSpace(session), slackToken: bytes.TrimSpace(token), client: client, now: time.Now}, c.Journal, nil
}

func validOrigin(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	return host != "slack.com" && !strings.HasSuffix(host, ".slack.com") && strings.Contains(host, ".") && net.ParseIP(host) == nil &&
		hostPattern.MatchString(host) && value == "https://"+host
}

func absolutePath(value string) bool { return filepath.IsAbs(value) && filepath.Clean(value) == value }

func privateFile(path string, maximum int64) ([]byte, error) {
	if !absolutePath(path) {
		return nil, invalidRoute
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > maximum {
		return nil, invalidRoute
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		clear(raw)
		return nil, invalidRoute
	}
	return raw, nil
}
