// PostgreSQL schema and migrations. Each step is safe to repeat.
// Listing timestamps are stored with millisecond precision so that page cursors can express them exactly.
import { randomBytes } from 'node:crypto';
import { SEALED_COLUMNS, markLookalikes } from './vault.js';
export async function applyPostgresSchema(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS postry_tenants (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp());
    CREATE TABLE IF NOT EXISTS postry_projects (
      id TEXT NOT NULL, tenant_id TEXT NOT NULL, name TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id) REFERENCES postry_tenants(id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_api_keys (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL, digest CHAR(64) NOT NULL UNIQUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), revoked_at TIMESTAMPTZ, expires_at TIMESTAMPTZ,
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_verified_domains (
      domain TEXT NOT NULL, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, verification_digest CHAR(64) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), verified_at TIMESTAMPTZ,
      PRIMARY KEY(domain,tenant_id,project_id),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_mailboxes (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, address TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    ALTER TABLE postry_api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
    ALTER TABLE postry_api_keys ADD COLUMN IF NOT EXISTS restrictions JSONB NOT NULL DEFAULT '{}';
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='postry_verified_domains'::regclass AND contype='p'
        AND pg_get_constraintdef(oid)='PRIMARY KEY (domain)') THEN
        ALTER TABLE postry_verified_domains DROP CONSTRAINT postry_verified_domains_pkey;
        ALTER TABLE postry_verified_domains ADD PRIMARY KEY(domain,tenant_id,project_id);
      END IF;
    END $$;
    CREATE UNIQUE INDEX IF NOT EXISTS postry_verified_domain_owner ON postry_verified_domains(domain) WHERE verified_at IS NOT NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS postry_mailboxes_address_unique ON postry_mailboxes(lower(address));
    CREATE UNIQUE INDEX IF NOT EXISTS postry_mailboxes_scope_id ON postry_mailboxes(tenant_id,project_id,id);
    CREATE TABLE IF NOT EXISTS postry_mailbox_aliases (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL, address TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id,mailbox_id) REFERENCES postry_mailboxes(tenant_id,project_id,id) ON DELETE CASCADE);
    CREATE UNIQUE INDEX IF NOT EXISTS postry_mailbox_alias_address_unique ON postry_mailbox_aliases(lower(address));
    CREATE TABLE IF NOT EXISTS postry_mailbox_addresses (address TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS postry_drafts (
      id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL, to_json JSONB NOT NULL,
      subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE INDEX IF NOT EXISTS postry_drafts_scope_updated ON postry_drafts(tenant_id,project_id,updated_at DESC);
    CREATE TABLE IF NOT EXISTS postry_templates (
      id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL, subject TEXT NOT NULL,
      text_body TEXT NOT NULL, html_body TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), UNIQUE(tenant_id,project_id,name),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_messages (
      id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL,
      to_json JSONB NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL,
      status TEXT NOT NULL, idempotency_key TEXT, payload_hash CHAR(64) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      UNIQUE(tenant_id,project_id,id), UNIQUE(tenant_id,project_id,idempotency_key),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE INDEX IF NOT EXISTS postry_messages_scope_created ON postry_messages(tenant_id,project_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS postry_jobs (
      id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, payload JSONB NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('queued','processing','completed','failed','delivery_uncertain','cancelled')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      attempts INTEGER NOT NULL DEFAULT 0, lease_owner TEXT, lease_expires_at TIMESTAMPTZ, last_error_code TEXT, completed_at TIMESTAMPTZ,
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='postry_jobs'::regclass AND conname='postry_jobs_status_check'
        AND pg_get_constraintdef(oid) NOT LIKE '%cancelled%') THEN
        ALTER TABLE postry_jobs DROP CONSTRAINT postry_jobs_status_check;
        ALTER TABLE postry_jobs ADD CONSTRAINT postry_jobs_status_check CHECK (status IN ('queued','processing','completed','failed','delivery_uncertain','cancelled'));
      END IF;
    END $$;
    CREATE TABLE IF NOT EXISTS postry_draft_sends (
      tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, draft_id UUID NOT NULL, message_id UUID NOT NULL,
      idempotency_key TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      PRIMARY KEY(tenant_id,project_id,draft_id), UNIQUE(tenant_id,project_id,idempotency_key),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE,
      FOREIGN KEY(tenant_id,project_id,message_id) REFERENCES postry_messages(tenant_id,project_id,id) ON DELETE CASCADE);
    CREATE INDEX IF NOT EXISTS postry_jobs_claim_idx ON postry_jobs(status,available_at,created_at);
    CREATE INDEX IF NOT EXISTS postry_jobs_scope_idx ON postry_jobs(tenant_id,project_id,status);
    CREATE TABLE IF NOT EXISTS postry_delivery_recipients (
      tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id UUID NOT NULL, recipient TEXT NOT NULL,
      status TEXT NOT NULL, response_code INTEGER, attempts INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      PRIMARY KEY(tenant_id,project_id,message_id,recipient),
      FOREIGN KEY(tenant_id,project_id,message_id) REFERENCES postry_messages(tenant_id,project_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_inbound_messages (
      id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL, envelope_from TEXT,
      subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, raw_mime BYTEA NOT NULL, status TEXT NOT NULL,
      auth_results JSONB NOT NULL DEFAULT '{}'::jsonb, message_id_header TEXT, in_reply_to TEXT, references_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id,mailbox_id) REFERENCES postry_mailboxes(tenant_id,project_id,id) ON DELETE CASCADE);
    ALTER TABLE postry_inbound_messages ADD COLUMN IF NOT EXISTS from_address TEXT;
    ALTER TABLE postry_inbound_messages ADD COLUMN IF NOT EXISTS seen_at TIMESTAMPTZ(3);
    ALTER TABLE postry_inbound_messages ADD COLUMN IF NOT EXISTS folder TEXT NOT NULL DEFAULT 'inbox';
    ALTER TABLE postry_inbound_messages ADD COLUMN IF NOT EXISTS labels JSONB NOT NULL DEFAULT '[]';
    ALTER TABLE postry_inbound_messages ADD COLUMN IF NOT EXISTS scan_status TEXT NOT NULL DEFAULT 'not_scanned';
    CREATE TABLE IF NOT EXISTS postry_inbound_rules (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT, rule JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_domain_routing (
      tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, domain TEXT NOT NULL, catch_all_mailbox_id TEXT, postmaster_mailbox_id TEXT,
      PRIMARY KEY(tenant_id,project_id,domain), FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_users (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES postry_tenants(id) ON DELETE CASCADE, email TEXT NOT NULL, name TEXT NOT NULL,
      password_hash TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), UNIQUE(tenant_id,email));
    CREATE TABLE IF NOT EXISTS postry_memberships (
      user_id TEXT NOT NULL REFERENCES postry_users(id) ON DELETE CASCADE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','member')), PRIMARY KEY(user_id,project_id),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_mailbox_grants (
      user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL, PRIMARY KEY(user_id,mailbox_id),
      FOREIGN KEY(user_id,project_id) REFERENCES postry_memberships(user_id,project_id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_user_tokens (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, digest TEXT NOT NULL UNIQUE,
      expires_at TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(user_id,project_id) REFERENCES postry_memberships(user_id,project_id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_forwardings (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL REFERENCES postry_mailboxes(id) ON DELETE CASCADE,
      address TEXT NOT NULL, code_digest TEXT, attempts INTEGER NOT NULL DEFAULT 0, expires_at TIMESTAMPTZ NOT NULL, confirmed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), UNIQUE(mailbox_id,address));
    CREATE TABLE IF NOT EXISTS postry_forward_jobs (
      inbound_id UUID NOT NULL REFERENCES postry_inbound_messages(id) ON DELETE CASCADE,
      forwarding_id TEXT NOT NULL REFERENCES postry_forwardings(id) ON DELETE CASCADE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
      state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(inbound_id,forwarding_id));
    CREATE INDEX IF NOT EXISTS postry_forward_jobs_due ON postry_forward_jobs(state,available_at);
    CREATE INDEX IF NOT EXISTS postry_forward_jobs_rate ON postry_forward_jobs(forwarding_id,created_at);
    CREATE INDEX IF NOT EXISTS postry_inbound_scope_created ON postry_inbound_messages(tenant_id,project_id,mailbox_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS postry_mta_sts_policies (
      domain TEXT PRIMARY KEY, policy_id TEXT NOT NULL, mode TEXT NOT NULL, mx_json TEXT NOT NULL, max_age INTEGER NOT NULL, fetched_at BIGINT NOT NULL);
    CREATE TABLE IF NOT EXISTS postry_events (
      id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id UUID,
      event_type TEXT NOT NULL, payload JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);`);
    const duplicates = await pool.query(`SELECT lower(address) AS address, count(*) AS count FROM (
    SELECT address FROM postry_mailboxes UNION ALL SELECT address FROM postry_mailbox_aliases
  ) registered GROUP BY lower(address) HAVING count(*) > 1`);
    if (duplicates.rowCount)
        throw new Error('mailbox address migration found duplicate mailbox or alias addresses');
    await pool.query(`INSERT INTO postry_mailbox_addresses(address)
    SELECT lower(address) FROM postry_mailboxes UNION SELECT lower(address) FROM postry_mailbox_aliases
    ON CONFLICT DO NOTHING`);
    await pool.query(`ALTER TABLE postry_api_keys ADD COLUMN IF NOT EXISTS scopes TEXT NOT NULL DEFAULT 'read,send,manage';
    ALTER TABLE postry_verified_domains ADD COLUMN IF NOT EXISTS checked_at TIMESTAMPTZ;
    ALTER TABLE postry_verified_domains ADD COLUMN IF NOT EXISTS misses INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE postry_events ADD COLUMN IF NOT EXISTS webhook_status TEXT NOT NULL DEFAULT 'queued';
    ALTER TABLE postry_events ADD COLUMN IF NOT EXISTS webhook_attempts INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE postry_events ADD COLUMN IF NOT EXISTS webhook_available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp();
    ALTER TABLE postry_events ADD COLUMN IF NOT EXISTS webhook_lease_owner TEXT;
    ALTER TABLE postry_events ADD COLUMN IF NOT EXISTS webhook_lease_until TIMESTAMPTZ;
    CREATE INDEX IF NOT EXISTS postry_events_webhook_idx ON postry_events(tenant_id,project_id,webhook_status,webhook_available_at);
    CREATE TABLE IF NOT EXISTS postry_webhooks (id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, url TEXT NOT NULL, secret TEXT NOT NULL,
      created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(), UNIQUE(tenant_id,project_id,url),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_webhook_deliveries (event_id UUID NOT NULL REFERENCES postry_events(id) ON DELETE CASCADE,
      webhook_id UUID NOT NULL REFERENCES postry_webhooks(id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
      response_code INTEGER, available_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(), updated_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(),
      lease_owner TEXT, lease_until TIMESTAMPTZ(3), PRIMARY KEY(event_id,webhook_id));
    CREATE INDEX IF NOT EXISTS postry_webhook_deliveries_due ON postry_webhook_deliveries(status,available_at);
    CREATE OR REPLACE FUNCTION postry_fan_out_event() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
      INSERT INTO postry_webhook_deliveries(event_id,webhook_id)
        SELECT NEW.id,id FROM postry_webhooks WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id;
      RETURN NULL;
    END $$;
    CREATE OR REPLACE TRIGGER postry_webhook_fan_out AFTER INSERT ON postry_events FOR EACH ROW EXECUTE FUNCTION postry_fan_out_event();
    CREATE TABLE IF NOT EXISTS postry_instance_secrets (name TEXT PRIMARY KEY, value BYTEA NOT NULL);
    ALTER TABLE postry_messages ADD COLUMN IF NOT EXISTS extra_json JSONB NOT NULL DEFAULT '{}';
    ALTER TABLE postry_drafts ADD COLUMN IF NOT EXISTS extra_json JSONB NOT NULL DEFAULT '{}';
    CREATE TABLE IF NOT EXISTS postry_template_versions (id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, template_id UUID NOT NULL,
      version INTEGER NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, created_at TIMESTAMPTZ(3) NOT NULL,
      UNIQUE(template_id,version), FOREIGN KEY(template_id) REFERENCES postry_templates(id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_attachments (id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id UUID NOT NULL,
      position INTEGER NOT NULL, filename TEXT NOT NULL, content_type TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
      UNIQUE(message_id,position), FOREIGN KEY(tenant_id,project_id,message_id) REFERENCES postry_messages(tenant_id,project_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_provider_connections (id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, provider TEXT NOT NULL, account TEXT,
      status TEXT NOT NULL, scopes TEXT NOT NULL, secret TEXT NOT NULL, state_hash CHAR(64) UNIQUE, expires_at TIMESTAMPTZ(3), created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_imported_messages (tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL, source_hash CHAR(64) NOT NULL,
      created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(tenant_id,project_id,mailbox_id,source_hash),
      FOREIGN KEY(tenant_id,project_id,mailbox_id) REFERENCES postry_mailboxes(tenant_id,project_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_audit_events (id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, key_id TEXT, action TEXT NOT NULL,
      target TEXT, outcome TEXT NOT NULL, created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE INDEX IF NOT EXISTS postry_audit_scope_created ON postry_audit_events(tenant_id,project_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS postry_suppressions (tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, address TEXT NOT NULL, reason TEXT NOT NULL,
      created_at TIMESTAMPTZ(3) NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(tenant_id,project_id,address),
      FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS postry_dsn_reports (report_hash CHAR(64) PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
      message_id UUID NOT NULL, recipient TEXT NOT NULL, action TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      FOREIGN KEY(tenant_id,project_id,message_id) REFERENCES postry_messages(tenant_id,project_id,id) ON DELETE CASCADE);`);
    await pool.query("INSERT INTO postry_instance_secrets(name,value) VALUES('dsn',$1) ON CONFLICT DO NOTHING", [randomBytes(32)]);
    await pool.query(`CREATE TABLE IF NOT EXISTS postry_smtp_rate_limits (scope TEXT PRIMARY KEY, window_start BIGINT NOT NULL, count INTEGER NOT NULL);
    DO $$ DECLARE item record; BEGIN
      FOR item IN SELECT table_name,column_name FROM information_schema.columns WHERE table_schema=current_schema()
        AND data_type='timestamp with time zone' AND datetime_precision>3 AND column_name IN ('created_at','updated_at')
        AND table_name IN ('postry_mailboxes','postry_drafts','postry_messages','postry_inbound_messages','postry_events')
      LOOP EXECUTE format('ALTER TABLE %I ALTER COLUMN %I TYPE timestamptz(3)', item.table_name, item.column_name); END LOOP;
    END $$;`);
}
// Data migration of schema 8; see markLookalikes. One transaction, so a failure leaves nothing half marked.
export async function markPostgresLookalikes(pool) {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        for (const [table, columns] of SEALED_COLUMNS) {
            if (table === 'webhooks')
                continue; // never held unsealed lookalikes
            const name = `postry_${table}`;
            const suspect = columns.map((column) => (column === 'raw_mime' ? `substring(${column} from 1 for 3)='\\x017065'::bytea` : `left(${column},3)=chr(1)||'pe'`)).join(' OR ');
            const { rows: ids } = await client.query(`SELECT id FROM ${name} WHERE ${suspect} FOR UPDATE`);
            for (const { id } of ids) {
                const { rows: [row] } = await client.query(`SELECT ${columns.join(',')} FROM ${name} WHERE id=$1`, [id]);
                for (const [column, value] of markLookalikes(row, columns))
                    await client.query(`UPDATE ${name} SET ${column}=$1 WHERE id=$2`, [value, id]);
            }
        }
        await client.query('COMMIT');
    }
    catch (error) {
        await client.query('ROLLBACK').catch(() => { });
        throw error;
    }
    finally {
        client.release();
    }
}
