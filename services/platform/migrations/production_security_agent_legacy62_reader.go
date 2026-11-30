package migrations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
)

// These sources are an independent supplement. The registered public62
// checksum and the predecessor migration artifacts retain their original bytes.
//
//go:embed sql/security_agent_legacy62_reader.up.sql
var legacy62ReaderSource string

//go:embed sql/security_agent_62_reader.identity.sql
var reader62IdentityTemplate string

// Each supplemental reader seals its private namespace, its projection functions,
// and the ACLs and policies of the relations those functions actually read.
func reader62IdentitySQL(namespace, roots, boundary string) string {
	return strings.NewReplacer("-- reader namespace", namespace, "-- projection roots", roots,
		"-- projection boundary", boundary).Replace(reader62IdentityTemplate)
}

func legacy62ReaderIdentitySQL() string {
	return reader62IdentitySQL("zasp_legacy62", `  ('public','zasp_production_security_agent_existing_tests_run_context_core'),
  ('public','zasp_production_security_agent_existing_tests_public_step'),
  ('public','zasp_security_agent_principal_ready'),
  ('zasp_ordered_public62','authorize'),('zasp_ordered_public62','classify')`, "")
}

const legacy62ReaderDownSQL = `DROP FUNCTION zasp_legacy62.run_context(text,text,text,text,text,text,text,text,text);
DROP FUNCTION zasp_legacy62.ready(text,text,text,text);
DROP SCHEMA zasp_legacy62;`

func SecurityAgentLegacy62ReaderChecksum() string {
	sum := sha256.Sum256([]byte(legacy62ReaderSource + "\x00" + legacy62ReaderIdentitySQL() + "\x00" + legacy62ReaderDownSQL))
	return hex.EncodeToString(sum[:])
}

func SecurityAgentLegacy62ReaderFingerprint() string {
	return "c517a428bde5b04b510c2be9afd95dc298c3a5295f7615f20740e51fa8255a6f"
}

func legacy62ReaderUpSQL() string {
	return strings.NewReplacer("-- public62 checksum", ProductionSecurityAgentPublic().Checksum(),
		"-- public62 fingerprint", SecurityAgentPublicFingerprint(), "-- legacy62 reader checksum", SecurityAgentLegacy62ReaderChecksum(),
		"-- legacy62 reader fingerprint", SecurityAgentLegacy62ReaderFingerprint(), "-- legacy62 identity query", legacy62ReaderIdentitySQL()).Replace(legacy62ReaderSource)
}

// Verify the privileged entrypoint from the application as well as inside it.
// A replaced function must never execute as part of the normal read. On catalog
// drift the sentinel fails the closed envelope decoder, whereas SQL NULL denotes
// an authorized lookup that did not find a visible row.
func SecurityAgentLegacy62RunContextSQL() string {
	return `WITH locked AS MATERIALIZED (
 SELECT pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended('zasp-schema-migrations',0))
), pins(checksum,fingerprint) AS MATERIALIZED (SELECT $8::text,$9::text FROM locked)
SELECT CASE WHEN (` + legacy62ReaderIdentitySQL() + `)=$9 THEN
 (SELECT v FROM zasp_legacy62.run_context($1,$2,$3,$4,$5,$6,$7,$8,$9) v)
 ELSE '{"catalog_unavailable":true}'::jsonb END`
}

const legacy62ReaderReadySQL = `SELECT zasp_legacy62.ready($1,$2,$3,$4)`

func verifyLegacy62Reader(ctx context.Context, tx Transaction) error {
	checksum, fingerprint := SecurityAgentLegacy62ReaderChecksum(), SecurityAgentLegacy62ReaderFingerprint()
	var matches bool
	identitySQL := `WITH pins(checksum,fingerprint) AS (VALUES($1::text,$2::text)) SELECT COALESCE((` + legacy62ReaderIdentitySQL() + `)=$2,false)`
	if err := scanRow(ctx, tx, identitySQL, []any{checksum, fingerprint}, &matches); err != nil {
		return fixedDatabaseError(ctx, err)
	}
	if !matches {
		return ErrInvalidState
	}
	args := []any{ProductionSecurityAgentPublic().Checksum(), SecurityAgentPublicFingerprint(), checksum, fingerprint}
	if err := scanRow(ctx, tx, legacy62ReaderReadySQL, args, &matches); err != nil {
		return fixedDatabaseError(ctx, err)
	}
	if !matches {
		return ErrInvalidState
	}
	return nil
}

// UpgradeProductionSecurityAgentLegacy62Reader retrofits an existing healthy
// historical release 62. It cannot install the ordered application itself.
func (r *Runner) UpgradeProductionSecurityAgentLegacy62Reader(ctx context.Context) error {
	return r.securityAgentPublic(ctx, true, true)
}
