# Product database settings shared by the local installer and its doctor command.
# shellcheck shell=bash

real_stack_database_provider() {
  if [ -n "${DATABASE_PROVIDER:-}" ]; then
    printf '%s\n' "$DATABASE_PROVIDER"
  elif [ -s "$1/database-provider" ]; then
    cat "$1/database-provider"
  elif [ -f "$1/up.done" ] && [ -z "${ZASP_REAL_STACK_DATABASE_HOST:-}" ]; then
    # Older installs recorded completion without recording the bundled provider.
    printf '%s\n' postgres
  else
    printf '%s\n' supabase
  fi
}

real_stack_database_error() {
  local provider="$1" dependencies="$2" host="${ZASP_REAL_STACK_DATABASE_HOST:-}" ref="${ZASP_REAL_STACK_DATABASE_PROJECT_REF:-}"
  case "$provider" in
    supabase|neon|postgres) ;;
    *) printf '%s\n' 'DATABASE_PROVIDER must be supabase, neon or postgres'; return ;;
  esac
  if [ "$dependencies" = native ] && { [ "$provider" != postgres ] || [ -n "$host" ]; }; then
    printf '%s\n' 'native dependencies require DATABASE_PROVIDER=postgres and an empty ZASP_REAL_STACK_DATABASE_HOST'
    return
  fi
  if [ -z "$host" ]; then
    if [ "$provider" != postgres ]; then
      printf '%s\n' 'ZASP_REAL_STACK_DATABASE_HOST must name the external PostgreSQL host'
    fi
    return
  fi
  if ! [[ "$host" =~ ^([a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(:[0-9]+)?$ ]]; then
    printf '%s\n' 'ZASP_REAL_STACK_DATABASE_HOST must be a host with an optional port'
    return
  fi
  case "$host" in
    *.pooler.supabase.com:6543|*.supabase.co:6543)
      printf '%s\n' 'use a Supabase direct or session-pooler endpoint, typically on port 5432'
      return ;;
    *.pooler.supabase.com|*.pooler.supabase.com:*)
      if [ -z "$ref" ]; then
        printf '%s\n' 'ZASP_REAL_STACK_DATABASE_PROJECT_REF is required for a Supabase session-pooler host'
        return
      fi ;;
  esac
  case "$ref" in
    *[!a-z0-9]*) printf '%s\n' 'ZASP_REAL_STACK_DATABASE_PROJECT_REF must contain lowercase letters and digits'; return ;;
  esac
  if [ ! -f "${ZASP_REAL_STACK_OPERATOR_DSN_FILE:-}" ] || [ ! -r "${ZASP_REAL_STACK_OPERATOR_DSN_FILE:-}" ] || [ ! -s "${ZASP_REAL_STACK_OPERATOR_DSN_FILE:-}" ]; then
    printf '%s\n' 'ZASP_REAL_STACK_OPERATOR_DSN_FILE must name a readable file containing the operator DSN'
  elif [ ! -f "${ZASP_REAL_STACK_DATABASE_PASSWORD_FILE:-}" ] || [ ! -r "${ZASP_REAL_STACK_DATABASE_PASSWORD_FILE:-}" ] || [ ! -s "${ZASP_REAL_STACK_DATABASE_PASSWORD_FILE:-}" ]; then
    printf '%s\n' 'ZASP_REAL_STACK_DATABASE_PASSWORD_FILE must name a readable file containing the service password'
  fi
}

real_stack_database_user() {
  case "${ZASP_REAL_STACK_DATABASE_HOST:-}" in
    *.pooler.supabase.com|*.pooler.supabase.com:*) printf '%s.%s\n' "$1" "$ZASP_REAL_STACK_DATABASE_PROJECT_REF" ;;
    *) printf '%s\n' "$1" ;;
  esac
}

real_stack_urlencode_password() {
  local LC_ALL=C password="$1" character offset
  for ((offset = 0; offset < ${#password}; offset++)); do
    character="${password:offset:1}"
    case "$character" in
      [a-zA-Z0-9.~_-]) printf '%s' "$character" ;;
      *) printf '%%%02X' "'$character" ;;
    esac
  done
}
