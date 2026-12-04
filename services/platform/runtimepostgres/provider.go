package runtimepostgres

import (
	"errors"
	"net/url"
	"strings"
)

const (
	ProviderSetting             = "DATABASE_PROVIDER"
	OperatorDSNSetting          = "ZASP_POSTGRES_DSN"
	supabaseMigrationDSNSetting = "SUPABASE_MIGRATION_DATABASE_URL"
)

type Provider string

const (
	ProviderSupabase Provider = "supabase"
	ProviderNeon     Provider = "neon"
	ProviderPostgres Provider = "postgres"
)

func ParseProvider(value string) (Provider, error) {
	switch Provider(value) {
	case "", ProviderSupabase:
		return ProviderSupabase, nil
	case ProviderNeon, ProviderPostgres:
		return Provider(value), nil
	default:
		return "", errors.New("DATABASE_PROVIDER must be supabase, neon or postgres")
	}
}

// OperatorDSN selects the connection for migrations and installation commands.
// A caller can always supply the original, provider-neutral DSN explicitly.
func OperatorDSN(getenv func(string) string) (string, error) {
	provider, err := ParseProvider(getenv(ProviderSetting))
	if err != nil {
		return "", err
	}
	if dsn := getenv(OperatorDSNSetting); dsn != "" {
		return dsn, nil
	}
	if provider == ProviderSupabase {
		if dsn := getenv(supabaseMigrationDSNSetting); dsn != "" {
			return dsn, nil
		}
	}
	return "", errors.New("migration PostgreSQL DSN is required")
}

func supabasePooler(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".pooler.supabase.com")
}

func supabaseHost(host string) bool {
	return supabasePooler(host) || strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".supabase.co")
}

// Login splits a Supavisor username into the PostgreSQL role and project
// reference. The latter is part of the database endpoint on a shared pooler.
func Login(endpoint *url.URL) (role, project string) {
	if endpoint == nil || endpoint.User == nil {
		return "", ""
	}
	username := endpoint.User.Username()
	if !supabasePooler(endpoint.Hostname()) {
		return username, ""
	}
	role, project, ok := strings.Cut(username, ".")
	if !ok || role == "" || project == "" {
		return "", ""
	}
	for _, char := range project {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return "", ""
		}
	}
	return role, project
}
