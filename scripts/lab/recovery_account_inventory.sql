-- Run with psql -X -qAt as the authorized account reviewer.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
-- Fail if policies would silently filter the reviewer's view.
SET LOCAL row_security = off;
SET LOCAL statement_timeout = '30s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT id FROM public.auth_users)
       OR EXISTS (SELECT id FROM public.auth_users OFFSET 65536)
       OR EXISTS (SELECT id FROM public.projects OFFSET 65536)
       OR EXISTS (SELECT user_id FROM public.project_memberships OFFSET 65536)
       OR EXISTS (SELECT id FROM public.auth_users WHERE id COLLATE "C" !~ '^[0-9a-f]{32}$')
       OR EXISTS (SELECT id FROM public.projects WHERE id COLLATE "C" !~ '^[0-9a-f]{32}$')
       OR EXISTS (SELECT user_id FROM public.project_memberships
                  WHERE user_id COLLATE "C" !~ '^[0-9a-f]{32}$'
                     OR project_id COLLATE "C" !~ '^[0-9a-f]{32}$'
                     OR role COLLATE "C" NOT IN ('owner','admin','operator','viewer'))
    THEN
        RAISE EXCEPTION 'Unsupported recovery account inventory';
    END IF;
END
$$;

SELECT json_build_object(
    'schema', 'shapebox-recovery-accounts/v1',
    'kind', :'kind',
    'source_id', :'source_id',
    'accounts', (SELECT json_agg(json_build_object(
        'id', id, 'disabled', disabled_at IS NOT NULL, 'platform_admin', platform_admin)
        ORDER BY id COLLATE "C") FROM public.auth_users),
    'projects', COALESCE((SELECT json_agg(id ORDER BY id COLLATE "C") FROM public.projects), '[]'::json),
    'memberships', COALESCE((SELECT json_agg(json_build_object(
        'user_id', user_id, 'project_id', project_id, 'role', role)
        ORDER BY user_id COLLATE "C", project_id COLLATE "C") FROM public.project_memberships), '[]'::json)
);
COMMIT;
