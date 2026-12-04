{{- define "core.databaseProviderEnv" -}}
{{- $provider := (.Values.database | default dict).provider | default "supabase" -}}
{{- if not (has $provider (list "supabase" "neon" "postgres")) -}}
{{- fail "database.provider must be supabase, neon or postgres" -}}
{{- end -}}
- { name: DATABASE_PROVIDER, value: {{ $provider | quote }} }
{{- end -}}
