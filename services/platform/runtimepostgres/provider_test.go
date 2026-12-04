package runtimepostgres

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

func TestOperatorDSNProviderSelection(t *testing.T) {
	tests := []struct {
		name, provider, explicit, supabase, want string
	}{
		{name: "default Supabase", supabase: "supabase-dsn", want: "supabase-dsn"},
		{name: "explicit Supabase", provider: "supabase", supabase: "supabase-dsn", want: "supabase-dsn"},
		{name: "explicit DSN takes priority", explicit: "custom-dsn", supabase: "supabase-dsn", want: "custom-dsn"},
		{name: "Neon override", provider: "neon", explicit: "neon-dsn", supabase: "supabase-dsn", want: "neon-dsn"},
		{name: "Postgres override refuses Supabase fallback", provider: "postgres", supabase: "supabase-dsn"},
		{name: "invalid provider", provider: "typo", explicit: "custom-dsn"},
		{name: "missing DSN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]string{ProviderSetting: tt.provider, OperatorDSNSetting: tt.explicit, supabaseMigrationDSNSetting: tt.supabase}
			dsn, err := OperatorDSN(func(key string) string { return values[key] })
			if dsn != tt.want || (err != nil) != (tt.want == "") {
				t.Fatalf("OperatorDSN resolved the wrong setting: %v", err)
			}
		})
	}
}

func TestSupabaseSessionPoolerConnectionConfig(t *testing.T) {
	t.Setenv(TransportSetting, "tcp")
	dsn := "postgres://zasp_svc_api.projectref@aws-0-us-west-2.pooler.supabase.com:5432/zasp?sslmode=verify-full&jit=on"
	cfg, err := ParsePoolConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConnConfig.User != "zasp_svc_api.projectref" || cfg.ConnConfig.TLSConfig == nil || cfg.ConnConfig.TLSConfig.InsecureSkipVerify || cfg.ConnConfig.Port != 5432 {
		t.Fatal("Supabase pool configuration changed the connection identity")
	}
	if _, startupJIT := cfg.ConnConfig.RuntimeParams["jit"]; startupJIT || cfg.AfterConnect == nil {
		t.Fatal("Supabase session tuning must run after authentication")
	}
	for _, dsn := range []string{
		strings.Replace(dsn, ":5432", ":6543", 1),
		"postgres://zasp_svc_api@db.projectref.supabase.co:6543/zasp?sslmode=verify-full",
	} {
		if _, err := ParsePoolConfig(dsn); err == nil || !strings.Contains(err.Error(), "session-pooler") {
			t.Fatalf("transaction pooler: %v", err)
		}
		if _, err := Connect(context.Background(), dsn); err == nil || !strings.Contains(err.Error(), "session-pooler") {
			t.Fatalf("transaction pooler accepted for migration: %v", err)
		}
	}
	t.Setenv(TransportSetting, "websocket")
	if _, err := ParsePoolConfig(dsn); err == nil {
		t.Fatal("Supabase accepted Neon WebSocket transport")
	}
}

func TestSupavisorLogin(t *testing.T) {
	for _, tt := range []struct{ dsn, role, project string }{
		{"postgres://zasp_svc_api.projectref@aws-0-us-west-2.pooler.supabase.com/zasp", "zasp_svc_api", "projectref"},
		{"postgres://zasp_svc_api@db.projectref.supabase.co/zasp", "zasp_svc_api", ""},
		{"postgres://custom.login@neon.example/zasp", "custom.login", ""},
		{"postgres://missingproject@aws-0-us-west-2.pooler.supabase.com/zasp", "", ""},
		{"postgres://misformed.other.project@aws-0-us-west-2.pooler.supabase.com/zasp", "", ""},
	} {
		endpoint, err := url.Parse(tt.dsn)
		if err != nil {
			t.Fatal(err)
		}
		if role, project := Login(endpoint); role != tt.role || project != tt.project {
			t.Fatalf("Login(%s) = (%q, %q)", tt.dsn, role, project)
		}
	}
}
