import { SEALED_COLUMNS, markLookalikes } from './vault.js';
export function migrateSqlite(db) {
    db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;');
    db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS smtp_rate_limits (scope TEXT PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL,
      UNIQUE (tenant_id, id), FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS verified_domains (domain TEXT NOT NULL COLLATE NOCASE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
      verification_digest BLOB NOT NULL, created_at TEXT NOT NULL, verified_at TEXT,
      PRIMARY KEY(domain,tenant_id,project_id),
      FOREIGN KEY (tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL,
      digest BLOB NOT NULL UNIQUE, created_at TEXT NOT NULL, revoked_at TEXT, expires_at TEXT,
      FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS mailboxes (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, address TEXT NOT NULL,
      created_at TEXT NOT NULL, UNIQUE (tenant_id, project_id, address),
      FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    CREATE UNIQUE INDEX IF NOT EXISTS mailboxes_scope_id ON mailboxes(tenant_id, project_id, id);
    CREATE INDEX IF NOT EXISTS mailboxes_address_lookup ON mailboxes(lower(address));
    CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL,
      to_json TEXT NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, status TEXT NOT NULL,
      idempotency_key TEXT, payload_hash TEXT NOT NULL, created_at TEXT NOT NULL,
      UNIQUE (tenant_id, project_id, id), UNIQUE (tenant_id, project_id, idempotency_key),
      FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL,
      status TEXT NOT NULL, created_at TEXT NOT NULL, available_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
      lease_owner TEXT, lease_expires_at TEXT, last_error_code TEXT, completed_at TEXT,
      FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS local_captures (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL,
      to_json TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE (tenant_id, project_id, message_id),
      FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS inbound_messages (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL,
      envelope_from TEXT, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, raw_mime BLOB NOT NULL, created_at TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'accepted', auth_results_json TEXT NOT NULL DEFAULT '{}',
      FOREIGN KEY (tenant_id, project_id, mailbox_id) REFERENCES mailboxes(tenant_id, project_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS delivery_recipients (tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL, recipient TEXT NOT NULL,
      status TEXT NOT NULL, response_code INTEGER, attempts INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, project_id, message_id, recipient),
      FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS delivery_events (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT,
      event_type TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
      available_at TEXT NOT NULL, created_at TEXT NOT NULL, delivered_at TEXT,
      FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS dsn_reports (report_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
      message_id TEXT NOT NULL, recipient TEXT NOT NULL, action TEXT NOT NULL, created_at TEXT NOT NULL,
      FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS template_versions (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, template_id TEXT NOT NULL,
      version INTEGER NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, created_at TEXT NOT NULL,
      UNIQUE (template_id, version), FOREIGN KEY (template_id) REFERENCES templates(id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS attachments (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL,
      position INTEGER NOT NULL, filename TEXT NOT NULL, content_type TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
      UNIQUE (message_id, position), FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS provider_connections (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, provider TEXT NOT NULL, account TEXT,
      status TEXT NOT NULL, scopes TEXT NOT NULL, secret TEXT NOT NULL, state_hash TEXT UNIQUE, expires_at TEXT, created_at TEXT NOT NULL,
      FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS imported_messages (tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL, source_hash TEXT NOT NULL,
      created_at TEXT NOT NULL, PRIMARY KEY (tenant_id, project_id, mailbox_id, source_hash),
      FOREIGN KEY (tenant_id, project_id, mailbox_id) REFERENCES mailboxes(tenant_id, project_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS audit_events (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, key_id TEXT, action TEXT NOT NULL,
      target TEXT, outcome TEXT NOT NULL, created_at TEXT NOT NULL,
      FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    CREATE INDEX IF NOT EXISTS audit_scope_listing_idx ON audit_events(tenant_id, project_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS suppressions (tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, address TEXT NOT NULL, reason TEXT NOT NULL,
      created_at TEXT NOT NULL, PRIMARY KEY (tenant_id, project_id, address),
      FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS drafts (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL,
      to_json TEXT NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS draft_sends (tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, draft_id TEXT NOT NULL, message_id TEXT NOT NULL,
      idempotency_key TEXT, created_at TEXT NOT NULL, PRIMARY KEY(tenant_id,project_id,draft_id),
      FOREIGN KEY (tenant_id,project_id,message_id) REFERENCES messages(tenant_id,project_id,id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS mailbox_aliases (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL,
      address TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
      FOREIGN KEY (tenant_id, project_id, mailbox_id) REFERENCES mailboxes(tenant_id, project_id, id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS mailbox_addresses (address TEXT PRIMARY KEY COLLATE NOCASE);
    CREATE TABLE IF NOT EXISTS templates (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL,
      subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      UNIQUE(tenant_id, project_id, name), FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
    INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ','now'));
  `);
    const jobColumns = db.prepare('PRAGMA table_info(jobs)').all();
    if (!jobColumns.some((column) => column.name === 'attempts')) {
        db.exec(`BEGIN IMMEDIATE;
      ALTER TABLE jobs RENAME TO jobs_legacy;
      CREATE TABLE jobs (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL,
        status TEXT NOT NULL, created_at TEXT NOT NULL, available_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        lease_owner TEXT, lease_expires_at TEXT, last_error_code TEXT, completed_at TEXT,
        FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
      INSERT INTO jobs(id,tenant_id,project_id,message_id,status,created_at,available_at,completed_at)
        SELECT id,tenant_id,project_id,message_id,status,created_at,created_at,completed_at FROM jobs_legacy;
      DROP TABLE jobs_legacy;
      COMMIT;`);
    }
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    const inboundColumns = db.prepare('PRAGMA table_info(inbound_messages)').all();
    if (!inboundColumns.some((column) => column.name === 'status'))
        db.exec("ALTER TABLE inbound_messages ADD COLUMN status TEXT NOT NULL DEFAULT 'accepted'");
    if (!inboundColumns.some((column) => column.name === 'auth_results_json'))
        db.exec("ALTER TABLE inbound_messages ADD COLUMN auth_results_json TEXT NOT NULL DEFAULT '{}'");
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (3, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    const inboundV5Columns = db.prepare('PRAGMA table_info(inbound_messages)').all();
    if (!inboundV5Columns.some((column) => column.name === 'message_id_header'))
        db.exec('ALTER TABLE inbound_messages ADD COLUMN message_id_header TEXT');
    if (!inboundV5Columns.some((column) => column.name === 'in_reply_to'))
        db.exec('ALTER TABLE inbound_messages ADD COLUMN in_reply_to TEXT');
    if (!inboundV5Columns.some((column) => column.name === 'references_json'))
        db.exec("ALTER TABLE inbound_messages ADD COLUMN references_json TEXT NOT NULL DEFAULT '[]'");
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (5, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=6').get()) {
        db.exec('BEGIN IMMEDIATE');
        try {
            // Preserve legacy rows even when an earlier release admitted collisions.
            // The unique registry blocks new collisions; the legacy addresses stay
            // ambiguous and SMTP recipient lookup rejects them until an operator repairs ownership.
            db.exec(`INSERT OR IGNORE INTO mailbox_addresses(address) SELECT lower(address) FROM mailboxes
        UNION SELECT lower(address) FROM mailbox_aliases;
        INSERT INTO schema_migrations(version, applied_at) VALUES (6, strftime('%Y-%m-%dT%H:%M:%fZ','now'));`);
            db.exec('COMMIT');
        }
        catch (error) {
            db.exec('ROLLBACK');
            throw error;
        }
    }
    db.exec(`CREATE INDEX IF NOT EXISTS jobs_queue_ready_idx ON jobs(status,created_at,id,available_at,lease_expires_at);
    CREATE INDEX IF NOT EXISTS inbound_mailbox_listing_idx ON inbound_messages(mailbox_id,tenant_id,project_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS messages_scope_listing_idx ON messages(tenant_id,project_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS delivery_events_scope_listing_idx ON delivery_events(tenant_id,project_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS drafts_scope_listing_idx ON drafts(tenant_id,project_id,updated_at DESC);
    CREATE INDEX IF NOT EXISTS inbound_scope_idx ON inbound_messages(tenant_id,project_id);`);
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (7, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (8, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=9').get()) {
        db.exec(`BEGIN IMMEDIATE;
      CREATE TABLE verified_domains_v9 (domain TEXT NOT NULL COLLATE NOCASE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
        verification_digest BLOB NOT NULL, created_at TEXT NOT NULL, verified_at TEXT,
        PRIMARY KEY(domain,tenant_id,project_id),
        FOREIGN KEY (tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
      INSERT INTO verified_domains_v9 SELECT domain,tenant_id,project_id,verification_digest,created_at,verified_at FROM verified_domains;
      DROP TABLE verified_domains;
      ALTER TABLE verified_domains_v9 RENAME TO verified_domains;
      CREATE UNIQUE INDEX verified_domains_verified_owner ON verified_domains(domain) WHERE verified_at IS NOT NULL;
      INSERT INTO schema_migrations(version,applied_at) VALUES (9,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=10').get()) {
        const keyColumns = db.prepare('PRAGMA table_info(api_keys)').all();
        if (!keyColumns.some((column) => column.name === 'expires_at'))
            db.exec('ALTER TABLE api_keys ADD COLUMN expires_at TEXT');
        db.exec("INSERT INTO schema_migrations(version,applied_at) VALUES(10,strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=11').get()) {
        db.exec(`BEGIN IMMEDIATE;
      ALTER TABLE api_keys ADD COLUMN scopes TEXT NOT NULL DEFAULT 'read,send,manage';
      ALTER TABLE verified_domains ADD COLUMN checked_at TEXT;
      ALTER TABLE verified_domains ADD COLUMN misses INTEGER NOT NULL DEFAULT 0;
      INSERT INTO schema_migrations(version,applied_at) VALUES (11,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=12').get())
        markStoredLookalikes(db);
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=13').get()) {
        db.exec(`BEGIN IMMEDIATE;
      ALTER TABLE messages ADD COLUMN extra_json TEXT NOT NULL DEFAULT '{}';
      ALTER TABLE drafts ADD COLUMN extra_json TEXT NOT NULL DEFAULT '{}';
      INSERT INTO schema_migrations(version,applied_at) VALUES (13,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=14').get()) {
        db.exec(`BEGIN IMMEDIATE;
      ALTER TABLE api_keys ADD COLUMN restrictions_json TEXT NOT NULL DEFAULT '{}';
      INSERT INTO schema_migrations(version,applied_at) VALUES (14,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=15').get()) {
        db.exec(`BEGIN IMMEDIATE;
      ALTER TABLE inbound_messages ADD COLUMN from_address TEXT;
      ALTER TABLE inbound_messages ADD COLUMN seen_at TEXT;
      ALTER TABLE inbound_messages ADD COLUMN folder TEXT NOT NULL DEFAULT 'inbox';
      ALTER TABLE inbound_messages ADD COLUMN labels_json TEXT NOT NULL DEFAULT '[]';
      INSERT INTO schema_migrations(version,applied_at) VALUES (15,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=16').get()) {
        db.exec(`BEGIN IMMEDIATE;
      ALTER TABLE inbound_messages ADD COLUMN scan_status TEXT NOT NULL DEFAULT 'not_scanned';
      CREATE TABLE inbound_rules(id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT, rule_json TEXT NOT NULL, created_at TEXT NOT NULL,
        FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE domain_routing(tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, domain TEXT NOT NULL, catch_all_mailbox_id TEXT, postmaster_mailbox_id TEXT,
        PRIMARY KEY(tenant_id,project_id,domain), FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
      INSERT INTO schema_migrations(version,applied_at) VALUES (16,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=17').get()) {
        db.exec(`BEGIN IMMEDIATE;
      CREATE TABLE users(id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE, email TEXT NOT NULL, name TEXT NOT NULL,
        password_hash TEXT, created_at TEXT NOT NULL, UNIQUE(tenant_id,email));
      CREATE TABLE memberships(user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin','member')), PRIMARY KEY(user_id,project_id),
        FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE mailbox_grants(user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL,
        PRIMARY KEY(user_id,mailbox_id), FOREIGN KEY(user_id,project_id) REFERENCES memberships(user_id,project_id) ON DELETE CASCADE);
      CREATE TABLE user_tokens(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, digest BLOB NOT NULL UNIQUE,
        expires_at TEXT NOT NULL, revoked_at TEXT, created_at TEXT NOT NULL,
        FOREIGN KEY(user_id,project_id) REFERENCES memberships(user_id,project_id) ON DELETE CASCADE);
      INSERT INTO schema_migrations(version,applied_at) VALUES (17,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=18').get()) {
        db.exec(`BEGIN IMMEDIATE;
      CREATE TABLE forwardings(id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
        mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE, address TEXT NOT NULL, code_digest TEXT, attempts INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL, confirmed_at TEXT, created_at TEXT NOT NULL, UNIQUE(mailbox_id,address));
      CREATE TABLE forward_jobs(inbound_id TEXT NOT NULL REFERENCES inbound_messages(id) ON DELETE CASCADE,
        forwarding_id TEXT NOT NULL REFERENCES forwardings(id) ON DELETE CASCADE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
        state TEXT NOT NULL, attempts INTEGER NOT NULL, available_at TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(inbound_id,forwarding_id));
      CREATE INDEX forward_jobs_due ON forward_jobs(state,available_at);
      CREATE INDEX forward_jobs_rate ON forward_jobs(forwarding_id,created_at);
      INSERT INTO schema_migrations(version,applied_at) VALUES (18,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
    addPolicyCache(db);
    addWebhooks(db);
}
function addPolicyCache(db) {
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=19').get()) {
        db.exec(`BEGIN IMMEDIATE;
      CREATE TABLE mta_sts_policies(domain TEXT PRIMARY KEY, policy_id TEXT NOT NULL, mode TEXT NOT NULL, mx_json TEXT NOT NULL,
        max_age INTEGER NOT NULL, fetched_at INTEGER NOT NULL);
      INSERT INTO schema_migrations(version,applied_at) VALUES (19,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
      COMMIT;`);
    }
}
function addWebhooks(db) {
    if (db.prepare('SELECT 1 FROM schema_migrations WHERE version=20').get())
        return;
    db.exec(`BEGIN IMMEDIATE;
    CREATE TABLE webhooks(id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, url TEXT NOT NULL, secret TEXT NOT NULL,
      created_at TEXT NOT NULL, UNIQUE(tenant_id,project_id,url), FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
    CREATE TABLE webhook_deliveries(event_id TEXT NOT NULL REFERENCES delivery_events(id) ON DELETE CASCADE,
      webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
      response_code INTEGER, available_at TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(event_id,webhook_id));
    CREATE INDEX webhook_deliveries_due ON webhook_deliveries(status,available_at);
    CREATE TRIGGER webhook_fan_out AFTER INSERT ON delivery_events BEGIN
      INSERT INTO webhook_deliveries(event_id,webhook_id,available_at,updated_at)
        SELECT NEW.id,id,NEW.available_at,NEW.created_at FROM webhooks WHERE tenant_id=NEW.tenant_id AND project_id=NEW.project_id;
    END;
    INSERT INTO schema_migrations(version,applied_at) VALUES (20,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
    COMMIT;`);
}
function markStoredLookalikes(db) {
    db.exec('BEGIN IMMEDIATE');
    try {
        for (const [table, columns] of SEALED_COLUMNS) {
            if (table === 'webhooks')
                continue; // created after this migration
            const suspect = columns.map((column) => `substr(CAST(${column} AS TEXT),1,3)=char(1)||'pe'`).join(' OR ');
            for (const { id } of db.prepare(`SELECT id FROM ${table} WHERE ${suspect}`).all()) {
                const row = db.prepare(`SELECT ${columns.join(',')} FROM ${table} WHERE id=?`).get(id);
                if (row.raw_mime)
                    row.raw_mime = Buffer.from(row.raw_mime);
                for (const [column, value] of markLookalikes(row, columns))
                    db.prepare(`UPDATE ${table} SET ${column}=? WHERE id=?`).run(value, id);
            }
        }
        db.exec("INSERT INTO schema_migrations(version,applied_at) VALUES (12,strftime('%Y-%m-%dT%H:%M:%fZ','now')); COMMIT;");
    }
    catch (error) {
        db.exec('ROLLBACK');
        throw error;
    }
}
