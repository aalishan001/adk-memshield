# Bringing an existing pgvector table under adk-memshield

This guide is for a team that already has its own pgvector memories table and
wants adk-memshield's row-level isolation on it, without moving the data to a
fresh table. The README covers new installs and upgrading from 0.1.x; this
covers the third case, a table adk-memshield did not create.

Run every step below as the table owner (the admin DSN, for example
`postgres`), not as `memshield_app`. The application role must never own the
table: a role that owns a table can disable RLS on it, and
`verify_rls_posture()` refuses to run against a table its role owns.

All SQL snippets in this guide were run against PostgreSQL 16 with pgvector
(the same major versions as the compose database in `docker-compose.yml`,
`pgvector/pgvector:0.8.7-pg16`).

## 1. What adk-memshield expects

The table must end up with the columns from `sql/01_schema.sql`:

| Column | Type | Notes |
| --- | --- | --- |
| `id` | `UUID PRIMARY KEY DEFAULT gen_random_uuid()` | |
| `app_name` | `TEXT NOT NULL CHECK (app_name <> '')` | Identity, see below |
| `tenant_id` | `TEXT NOT NULL CHECK (tenant_id <> '')` | Identity, see below |
| `user_id` | `TEXT NOT NULL CHECK (user_id <> '')` | Identity, see below |
| `session_id` | `TEXT` | Nullable |
| `author` | `TEXT DEFAULT 'user'` | |
| `scope` | `TEXT NOT NULL DEFAULT 'private' CHECK (scope IN ('private', 'tenant_shared'))` | |
| `min_clearance` | `INTEGER NOT NULL DEFAULT 1 CHECK (min_clearance BETWEEN 1 AND 5)` | |
| `compartments` | `TEXT[] NOT NULL DEFAULT '{}' CHECK (array_position(compartments, NULL) IS NULL)` | |
| `content` | `TEXT NOT NULL` | |
| `custom_metadata` | `JSONB NOT NULL DEFAULT '{}'::jsonb` | |
| `embedding` | `vector(384) NOT NULL` | 384 dimensions; re-embed if yours differ |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` | |

The three identity columns (`app_name`, `tenant_id`, `user_id`) are what the
RLS policies match against. They reject empty strings: once a pooled
connection has used a session variable, it reads back as `''` (not `NULL`)
after the transaction ends, so an empty-string owner would otherwise match a
context-free query.

If your table already has these columns under other names, rename them
instead of adding new ones. If your embeddings are not 384 dimensions, they
must be re-embedded first: adk-memshield stores and searches `vector(384)`.

## 2. Add the missing columns and backfill the identity

Add the columns nullable first, backfill every existing row, then tighten
them. Backfilling before adding the `NOT NULL` and `CHECK` constraints keeps
one bad row from failing the whole change.

```sql
ALTER TABLE memories ADD COLUMN IF NOT EXISTS app_name TEXT;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS tenant_id TEXT;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS user_id TEXT;

-- Give every existing row an owner. Use your real app, tenant and user
-- values; the values below are placeholders. Rows you cannot attribute
-- must be fixed or deleted first, the next step refuses NULLs and ''.
UPDATE memories SET app_name = 'my_app' WHERE app_name IS NULL OR app_name = '';
UPDATE memories SET tenant_id = 'tenant_alpha' WHERE tenant_id IS NULL OR tenant_id = '';
UPDATE memories SET user_id = 'user_001' WHERE user_id IS NULL OR user_id = '';

ALTER TABLE memories ALTER COLUMN app_name SET NOT NULL;
ALTER TABLE memories ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE memories ALTER COLUMN user_id SET NOT NULL;

ALTER TABLE memories ADD CONSTRAINT memories_app_name_check CHECK (app_name <> '');
ALTER TABLE memories ADD CONSTRAINT memories_tenant_id_check CHECK (tenant_id <> '');
ALTER TABLE memories ADD CONSTRAINT memories_user_id_check CHECK (user_id <> '');
```

Then add the remaining columns. A constant `DEFAULT` fills existing rows
without rewriting the table.

```sql
ALTER TABLE memories ADD COLUMN IF NOT EXISTS session_id TEXT;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS author TEXT NOT NULL DEFAULT 'user';
ALTER TABLE memories ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'private'
    CHECK (scope IN ('private', 'tenant_shared'));
ALTER TABLE memories ADD COLUMN IF NOT EXISTS min_clearance INTEGER NOT NULL DEFAULT 1
    CHECK (min_clearance BETWEEN 1 AND 5);
ALTER TABLE memories ADD COLUMN IF NOT EXISTS compartments TEXT[] NOT NULL DEFAULT '{}'
    CHECK (array_position(compartments, NULL) IS NULL);
ALTER TABLE memories ADD COLUMN IF NOT EXISTS custom_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
```

Existing rows keep exactly the visibility they had before this step: the
defaults are `scope = 'private'` and `compartments = '{}'`, so each row stays
visible only to its own `app_name` / `tenant_id` / `user_id`.

## 3. Indexes

The scope lookup index is what keeps per-tenant reads fast, and the
compartments index backs the compartment checks in the policies. Add them
with the names `sql/01_schema.sql` uses so the file stays idempotent:

```sql
CREATE INDEX IF NOT EXISTS idx_memories_scope_lookup
    ON memories (app_name, tenant_id, user_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_session_event
    ON memories (app_name, tenant_id, user_id, session_id, (custom_metadata->>'event_id'))
    WHERE custom_metadata ? 'event_id';

CREATE INDEX IF NOT EXISTS idx_memories_compartments
    ON memories USING GIN (compartments);
```

The session-event index makes repeated ingestion of the same session
idempotent: each (owner, session, event) is stored at most once.

## 4. The application role

The application must connect as a role that is not the table owner and does
not have `BYPASSRLS`. `sql/01_schema.sql` creates that role; the password
below is the local development default, rotate it in any real deployment.

```sql
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'memshield_app') THEN
    CREATE ROLE memshield_app LOGIN PASSWORD 'memshield_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO memshield_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON memories TO memshield_app;
```

Superusers bypass RLS even with `FORCE ROW LEVEL SECURITY`, so never point
the application DSN at `postgres` or any superuser role.

## 5. Enable RLS and apply the policies

```sql
ALTER TABLE memories ENABLE ROW LEVEL SECURITY;
ALTER TABLE memories FORCE ROW LEVEL SECURITY;
```

`FORCE` matters: without it, the table owner bypasses the policies, and the
owner is the role that runs migrations. Then apply the four policies from
`sql/01_schema.sql` (`memories_isolation_select`,
`memories_isolation_insert`, `memories_isolation_update`,
`memories_isolation_delete`). The simplest correct way is to run that file:
everything in it is idempotent (`IF NOT EXISTS` / `DROP POLICY IF EXISTS`),
and with the columns from step 2 in place it only adds the role, the grants,
the indexes, RLS and the policies.

```bash
psql "$ADMIN_DSN" -v ON_ERROR_STOP=1 -f sql/01_schema.sql
```

Read the policies before you run them. In short: reads see a row when the
bound `app_name` / `tenant_id` match and either the `user_id` matches or the
row is `tenant_shared` at or below the agent's clearance with no compartments
or a shared one; writes only touch the caller's own rows, never above the
writer's clearance ("no write-up") and never with a compartment the writer
does not hold ("no write-across").

## 6. Check the result with `verify_rls_posture()`

Point the service at the table and call `verify_rls_posture()` at startup. It
fails fast with `MemShieldConfigurationError` if the role can bypass RLS, owns
the table (or is a member of its owner role), the table lacks forced RLS, a
command has no policy, or a permissive policy that applies to the role never
references `app.current_tenant_id`. It runs automatically before the first
operation on a pool; calling it at startup surfaces the same failure earlier.

```python
from adk_memshield import MemShieldConfig, MemShieldMemoryService

memory_service = MemShieldMemoryService(
    MemShieldConfig(
        dsn="postgresql://memshield_app:memshield_pass@localhost:54329/memshield",
        tenant_id="tenant_alpha",
        agent_clearance=2,
        compartments=["finance"],
    )
)
memory_service.verify_rls_posture()  # optional: fail fast at startup
```

As a manual spot check, connect as `memshield_app`, bind an identity and
confirm another tenant's rows are invisible:

```sql
-- As memshield_app:
SELECT set_config('app.current_app_name', 'my_app', true);
SELECT set_config('app.current_tenant_id', 'tenant_alpha', true);
SELECT set_config('app.current_user_id', 'user_001', true);
SELECT count(*) FROM memories;  -- only this user's rows, plus shared rows at or below clearance 1
```

## 7. Locking on a large table

`ALTER TABLE` takes an `ACCESS EXCLUSIVE` lock, so reads and writes on
`memories` wait while a step runs. Two rules from the README's 0.1.x upgrade
notes apply here too:

- Add a `CHECK` constraint `NOT VALID` first, then `VALIDATE` it in a
  separate step, instead of the direct `ADD CONSTRAINT` form in step 2. The
  validation still scans the table, but it takes a weaker lock and does not
  block reads and writes the way the single-transaction form does:

  ```sql
  ALTER TABLE memories ADD CONSTRAINT memories_app_name_check CHECK (app_name <> '') NOT VALID;
  ALTER TABLE memories VALIDATE CONSTRAINT memories_app_name_check;
  ```

- Create an index `CONCURRENTLY`, outside any transaction block. It takes
  longer and cannot run inside `psql --single-transaction`, but it does not
  block writes:

  ```sql
  CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_memories_compartments
      ON memories USING GIN (compartments);
  ```

  The same applies to the B-tree and session-event indexes in step 3. Do not
  mix `CONCURRENTLY` into a script you run with `--single-transaction`.

On a large table, run the backfill in a quiet window or in batches (for
example `UPDATE ... WHERE ... LIMIT 10000` in a loop) so the `UPDATE` does
not hold a long transaction. The whole change is safe to run in stages: the
table stays usable after each step, and RLS only starts filtering once step
5 enables it.
