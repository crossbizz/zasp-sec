package migrations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
)

//go:embed sql/security_agent_activation_receipt62.up.sql
var activationReceipt62Source string

const activationReceipt62DownSQL = `DROP FUNCTION zasp_receipt62.supervised_activation(text,text,text,text,jsonb);
DROP FUNCTION zasp_receipt62.ready(text,text,text,text);
DROP SCHEMA zasp_receipt62;`

func activationReceipt62Identity() string {
	// Readiness and the base release fingerprint are pinned by the shared
	// catalog query. Traverse the receipt projection independently of them.
	return reader62IdentitySQL("zasp_receipt62", "  ('zasp_receipt62','supervised_activation')",
		" WHERE (n.nspname,child.proname)<>('zasp_receipt62','ready')")
}

func SecurityAgentActivationReceipt62Checksum() string {
	sum := sha256.Sum256([]byte(activationReceipt62Source + "\x00" + activationReceipt62Identity() + "\x00" + activationReceipt62DownSQL))
	return hex.EncodeToString(sum[:])
}

func SecurityAgentActivationReceipt62Fingerprint() string {
	return "31193b28f8065cb28c3edb7e30b77fa40a13502102afc1738ecc83b832873cbe"
}

func activationReceipt62UpSQL() string {
	return strings.NewReplacer("-- public62 checksum", ProductionSecurityAgentPublic().Checksum(),
		"-- public62 fingerprint", SecurityAgentPublicFingerprint(), "-- receipt checksum", SecurityAgentActivationReceipt62Checksum(),
		"-- receipt fingerprint", SecurityAgentActivationReceipt62Fingerprint(), "-- receipt identity query", activationReceipt62Identity()).Replace(activationReceipt62Source)
}

func SecurityAgentActivationReceipt62SQL() string {
	return `WITH locked AS MATERIALIZED (SELECT pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended('zasp-schema-migrations',0))),
 pins(checksum,fingerprint) AS MATERIALIZED (SELECT $3::text,$4::text FROM locked)
 SELECT CASE WHEN (` + activationReceipt62Identity() + `)=$4 THEN zasp_receipt62.supervised_activation($1,$2,$3,$4,$5::jsonb)
 ELSE '{"catalog_unavailable":true}'::jsonb END`
}

func verifyActivationReceipt62(ctx context.Context, tx Transaction) error {
	checksum, fingerprint := SecurityAgentActivationReceipt62Checksum(), SecurityAgentActivationReceipt62Fingerprint()
	var matches bool
	identitySQL := `WITH pins(checksum,fingerprint) AS (VALUES($1::text,$2::text)) SELECT COALESCE((` + activationReceipt62Identity() + `)=$2,false)`
	if err := scanRow(ctx, tx, identitySQL, []any{checksum, fingerprint}, &matches); err != nil {
		return fixedDatabaseError(ctx, err)
	}
	if !matches {
		return ErrInvalidState
	}
	args := []any{ProductionSecurityAgentPublic().Checksum(), SecurityAgentPublicFingerprint(), checksum, fingerprint}
	if err := scanRow(ctx, tx, `SELECT zasp_receipt62.ready($1,$2,$3,$4)`, args, &matches); err != nil {
		return fixedDatabaseError(ctx, err)
	}
	if !matches {
		return ErrInvalidState
	}
	return nil
}
