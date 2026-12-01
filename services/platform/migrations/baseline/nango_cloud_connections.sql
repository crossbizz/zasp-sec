-- Add Nango-backed cloud authorization without changing the provider, subject,
-- or collection credential class of integrations already in the database.
DO $nango_cloud_connections$
DECLARE
 definition text;
 edit record;
 nango CONSTANT text := '^ref:nango/connection/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
 gcp_key CONSTANT text := '^ref:gcp/service-account-key/[a-z0-9][a-z0-9._-]{7,127}$';
 gcp_scope CONSTANT text := '^(organizations/[1-9][0-9]{0,18}|folders/[1-9][0-9]{0,18}|projects/[a-z][a-z0-9-]{4,28}[a-z0-9])$';
 aws_external_id CONSTANT text := '^ref:aws/external-id/[A-Za-z0-9][A-Za-z0-9._-]{7,127}$';
 aws_role CONSTANT text := '^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}$';
 aws_region CONSTANT text := '^[a-z]{2}-[a-z]+-[1-9][0-9]?$';
 reference_case CONSTANT text := $v$CASE provider_value WHEN 'gcp' THEN configuration_value->>'identity_reference' WHEN 'saas' THEN configuration_value->>'connection_reference' WHEN 'aws' THEN configuration_value->>'external_id_reference' WHEN 'kubernetes' THEN configuration_value->>'connection_reference' ELSE configuration_value->>'client_secret_reference' END$v$;
BEGIN
 FOR edit IN SELECT * FROM (VALUES
  ('public.zasp_reference_authorization_configuration_valid(text,jsonb)',
   $v$(SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(configuration_value) key)=ARRAY['external_id_reference','region','role_arn']::text[]$v$,
   format($v$((SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(configuration_value) key)=ARRAY['external_id_reference','region','role_arn']::text[]
       OR ((SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(configuration_value) key)=ARRAY['connection_reference','external_id_reference','region','role_arn']::text[]
           AND configuration_value->>'connection_reference' ~ %L
           AND NOT EXISTS(SELECT 1 FROM jsonb_each(configuration_value) member WHERE jsonb_typeof(member.value)<>'string')))$v$,nango)),
  ('public.zasp_reference_authorization_configuration_valid(text,jsonb)',
   format($v$AND configuration_value->>'identity_reference' ~ %L)$v$,gcp_key),
   format($v$AND configuration_value->>'identity_reference' ~ %1$L)
    OR provider_value='gcp'
      AND (SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(configuration_value) key)=ARRAY['identity_reference','scope']::text[]
      AND NOT EXISTS(SELECT 1 FROM jsonb_each(configuration_value) member WHERE jsonb_typeof(member.value)<>'string')
      AND configuration_value->>'scope' ~ %2$L AND configuration_value->>'identity_reference' ~ %3$L$v$,gcp_key,gcp_scope,nango)),
  ('zasp_authorization80.integration_setup_valid(text,jsonb)',
   ' CASE k',
   format($v$ IF k='aws' AND keys=ARRAY['connection_reference','external_id_reference','region','role_arn'] THEN
  RETURN c->>'connection_reference'~%1$L AND c->>'external_id_reference'~%2$L AND c->>'role_arn'~%3$L AND c->>'region'~%4$L;
 END IF;
 IF k='gcp' AND keys=ARRAY['identity_reference','scope'] AND c->>'identity_reference'~%1$L THEN
  RETURN c->>'scope'~%5$L;
 END IF;
 CASE k$v$,nango,aws_external_id,aws_role,aws_region,gcp_scope)),
  ('public.zasp_complete_reference_authorization(text,text,text,text,text,text,text,text,text,bigint,jsonb,jsonb,text,text,text)',
   'reference_value<>('||reference_case||')',
   'reference_value<>COALESCE(CASE WHEN provider_value=''aws'' THEN configuration_value->>''connection_reference'' END, '||reference_case||')'),
  ('zasp_authorization80.integration_reference_native_complete(text,text,text,text,text,text,text,text,text,bigint,jsonb,jsonb,text,text,text)',
   'reference_value<>('||reference_case||')',
   'reference_value<>COALESCE(CASE WHEN provider_value=''aws'' THEN configuration_value->>''connection_reference'' END, '||reference_case||')')
 ) AS changes(target,old_text,new_text) LOOP
  definition := pg_get_functiondef(edit.target::regprocedure);
  CONTINUE WHEN position(edit.new_text IN definition)>0;
  IF length(definition)-length(replace(definition,edit.old_text,''))<>length(edit.old_text) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE=format('cloud connection predecessor changed: %s',edit.target);
  END IF;
  EXECUTE replace(definition,edit.old_text,edit.new_text);
 END LOOP;
END $nango_cloud_connections$;
