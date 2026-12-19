//! A [`Store`] in a tenant's own database, on any rustango backend.
//!
//! Four tables, named `{prefix}clients`, `{prefix}codes`, `{prefix}grants`
//! and `{prefix}keys`. Times are unix seconds and flags are 0/1, both in
//! `BIGINT`, so one schema reads the same on Postgres, MySQL and SQLite.
//! Create them with [`SqlStore::create_tables`], or put
//! [`SqlStore::ddl`] in your own migration.

use async_trait::async_trait;
use chrono::{DateTime, TimeZone as _, Utc};
use rustango::core::SqlValue;
use rustango::sql::{outside_atomic, raw_execute_pool, raw_query_pool, Pool};

use crate::error::BoxError;
use crate::store::{Client, Code, Grant, NewCode, SigningKey, Store};
use crate::types::ClientUpdate;

/// The default table prefix.
pub const DEFAULT_PREFIX: &str = "oidc_provider_";

/// One tenant's provider tables, on that tenant's pool.
#[derive(Clone)]
pub struct SqlStore {
    pool: Pool,
    prefix: String,
}

/// Only letters, digits and `_`: the prefix goes into SQL as is.
fn clean_prefix(prefix: &str) -> String {
    prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

fn ts(t: DateTime<Utc>) -> SqlValue {
    SqlValue::I64(t.timestamp())
}

fn opt_ts(t: Option<DateTime<Utc>>) -> SqlValue {
    t.map_or(SqlValue::Null, ts)
}

fn time(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().unwrap_or_default()
}

fn text(s: &str) -> SqlValue {
    SqlValue::String(s.to_owned())
}

fn opt_text(s: Option<&str>) -> SqlValue {
    s.map_or(SqlValue::Null, text)
}

fn flag(b: bool) -> SqlValue {
    SqlValue::I64(i64::from(b))
}

fn list(v: &[String]) -> SqlValue {
    SqlValue::String(serde_json::to_string(v).unwrap_or_else(|_| "[]".into()))
}

fn parse_list(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap_or_default()
}

type ClientRow = (
    String,
    String,
    Option<String>,
    i64,
    String,
    String,
    i64,
    i64,
    i64,
    Option<String>,
);

type CodeRow = (
    String,
    String,
    String,
    i64,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
);

type GrantRow = (String, String, String, String, i64, i64);

type KeyRow = (String, String, String, String, String, i64, Option<i64>);

const CLIENT_COLS: &str = "client_id, name, secret_hash, is_public, redirect_uris, \
allowed_scopes, active, created_at, updated_at, created_by";
const CODE_COLS: &str = "code_hash, subject, client_id, created_at, expires_at, redirect_uri, \
scope, nonce, code_challenge, code_challenge_method, used_at";
const GRANT_COLS: &str = "token_id, code_hash, client_id, subject, expires_at, revoked";
const KEY_COLS: &str = "kid, alg, public_pem, public_jwk, sealed_private, created_at, retired_at";

fn client_of(r: ClientRow) -> Client {
    Client {
        client_id: r.0,
        name: r.1,
        secret_hash: r.2,
        is_public: r.3 != 0,
        redirect_uris: parse_list(&r.4),
        allowed_scopes: parse_list(&r.5),
        active: r.6 != 0,
        created_at: time(r.7),
        updated_at: time(r.8),
        created_by: r.9,
    }
}

fn code_of(r: CodeRow) -> Code {
    Code {
        code_hash: r.0,
        subject: r.1,
        client_id: r.2,
        created_at: time(r.3),
        expires_at: time(r.4),
        redirect_uri: r.5,
        scope: r.6,
        nonce: r.7,
        code_challenge: r.8,
        code_challenge_method: r.9,
        used_at: r.10.map(time),
    }
}

fn key_of(r: KeyRow) -> SigningKey {
    SigningKey {
        kid: r.0,
        alg: r.1,
        public_pem: r.2,
        public_jwk: serde_json::from_str(&r.3).unwrap_or_default(),
        sealed_private: r.4,
        created_at: time(r.5),
        retired_at: r.6.map(time),
    }
}

impl SqlStore {
    /// The store on `pool`, with the default table prefix.
    #[must_use]
    pub fn new(pool: Pool) -> Self {
        Self::with_prefix(pool, DEFAULT_PREFIX)
    }

    /// The store on `pool`, with tables named `{prefix}clients` and so on.
    /// The prefix is used in SQL as is: keep it to letters, digits and `_`.
    #[must_use]
    pub fn with_prefix(pool: Pool, prefix: &str) -> Self {
        Self {
            pool,
            prefix: clean_prefix(prefix),
        }
    }

    /// The pool the tables are on.
    #[must_use]
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// The `CREATE TABLE IF NOT EXISTS` statements, for any backend.
    /// The prefix keeps only letters, digits and `_`, as in [`Self::with_prefix`].
    #[must_use]
    pub fn ddl(prefix: &str) -> Vec<String> {
        let prefix = clean_prefix(prefix);
        vec![
            format!(
                "CREATE TABLE IF NOT EXISTS {prefix}clients (\
                 client_id VARCHAR(64) NOT NULL PRIMARY KEY, \
                 name VARCHAR(255) NOT NULL, \
                 secret_hash VARCHAR(64) NULL, \
                 is_public BIGINT NOT NULL, \
                 redirect_uris TEXT NOT NULL, \
                 allowed_scopes TEXT NOT NULL, \
                 active BIGINT NOT NULL, \
                 created_at BIGINT NOT NULL, \
                 updated_at BIGINT NOT NULL, \
                 created_by VARCHAR(255) NULL)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {prefix}codes (\
                 code_hash VARCHAR(64) NOT NULL PRIMARY KEY, \
                 subject VARCHAR(255) NOT NULL, \
                 client_id VARCHAR(64) NOT NULL, \
                 created_at BIGINT NOT NULL, \
                 expires_at BIGINT NOT NULL, \
                 redirect_uri VARCHAR(2000) NULL, \
                 scope VARCHAR(255) NULL, \
                 nonce VARCHAR(255) NULL, \
                 code_challenge VARCHAR(43) NULL, \
                 code_challenge_method VARCHAR(16) NULL, \
                 used_at BIGINT NULL)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {prefix}grants (\
                 token_id VARCHAR(64) NOT NULL PRIMARY KEY, \
                 code_hash VARCHAR(64) NOT NULL UNIQUE, \
                 client_id VARCHAR(64) NOT NULL, \
                 subject VARCHAR(255) NOT NULL, \
                 expires_at BIGINT NOT NULL, \
                 revoked BIGINT NOT NULL)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {prefix}keys (\
                 kid VARCHAR(64) NOT NULL PRIMARY KEY, \
                 alg VARCHAR(16) NOT NULL, \
                 public_pem TEXT NOT NULL, \
                 public_jwk TEXT NOT NULL, \
                 sealed_private TEXT NOT NULL, \
                 created_at BIGINT NOT NULL, \
                 retired_at BIGINT NULL)"
            ),
        ]
    }

    /// Create the tables when they are missing.
    ///
    /// # Errors
    /// The database's.
    pub async fn create_tables(&self) -> Result<(), BoxError> {
        for sql in Self::ddl(&self.prefix) {
            raw_execute_pool(&sql, vec![], &self.pool).await?;
        }
        Ok(())
    }

    fn t(&self, name: &str) -> String {
        format!("{}{name}", self.prefix)
    }

    /// `n` placeholders, comma-separated, from 1.
    fn marks(&self, n: usize) -> String {
        let d = self.pool.dialect();
        (1..=n)
            .map(|i| d.placeholder(i))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn mark(&self, i: usize) -> String {
        self.pool.dialect().placeholder(i)
    }

    /// Write these columns of one client; `false` when there is none.
    async fn set_on_client(
        &self,
        client_id: &str,
        set: Vec<(&str, SqlValue)>,
    ) -> Result<bool, BoxError> {
        let (columns, mut binds): (Vec<_>, Vec<_>) = set.into_iter().unzip();
        let assignments: Vec<String> = columns
            .iter()
            .enumerate()
            .map(|(i, column)| format!("{column} = {}", self.mark(i + 1)))
            .collect();
        let sql = format!(
            "UPDATE {} SET {} WHERE client_id = {}",
            self.t("clients"),
            assignments.join(", "),
            self.mark(assignments.len() + 1)
        );
        binds.push(text(client_id));
        raw_execute_pool(&sql, binds, &self.pool).await?;
        // MySQL counts only changed rows, so the count can't tell.
        Ok(self.client(client_id).await?.is_some())
    }
}

#[async_trait]
impl Store for SqlStore {
    async fn clients(&self) -> Result<Vec<Client>, BoxError> {
        let sql = format!(
            "SELECT {CLIENT_COLS} FROM {} ORDER BY client_id",
            self.t("clients")
        );
        let rows: Vec<ClientRow> = raw_query_pool(&sql, vec![], &self.pool).await?;
        Ok(rows.into_iter().map(client_of).collect())
    }

    async fn client(&self, client_id: &str) -> Result<Option<Client>, BoxError> {
        let sql = format!(
            "SELECT {CLIENT_COLS} FROM {} WHERE client_id = {}",
            self.t("clients"),
            self.mark(1)
        );
        let rows: Vec<ClientRow> = raw_query_pool(&sql, vec![text(client_id)], &self.pool).await?;
        Ok(rows.into_iter().next().map(client_of))
    }

    async fn insert_client(&self, c: &Client) -> Result<bool, BoxError> {
        if self.client(&c.client_id).await?.is_some() {
            return Ok(false);
        }
        let sql = format!(
            "INSERT INTO {} ({CLIENT_COLS}) VALUES ({})",
            self.t("clients"),
            self.marks(10)
        );
        let binds = vec![
            text(&c.client_id),
            text(&c.name),
            opt_text(c.secret_hash.as_deref()),
            flag(c.is_public),
            list(&c.redirect_uris),
            list(&c.allowed_scopes),
            flag(c.active),
            ts(c.created_at),
            ts(c.updated_at),
            opt_text(c.created_by.as_deref()),
        ];
        match raw_execute_pool(&sql, binds, &self.pool).await {
            Ok(_) => Ok(true),
            // Lost a race for the id.
            Err(_) if self.client(&c.client_id).await?.is_some() => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    async fn update_client(
        &self,
        client_id: &str,
        changes: &ClientUpdate,
        at: DateTime<Utc>,
    ) -> Result<bool, BoxError> {
        let mut set = vec![("updated_at", ts(at))];
        if let Some(name) = &changes.name {
            set.push(("name", text(name)));
        }
        if let Some(uris) = &changes.redirect_uris {
            set.push(("redirect_uris", list(uris)));
        }
        if let Some(scopes) = &changes.allowed_scopes {
            set.push(("allowed_scopes", list(scopes)));
        }
        if let Some(active) = changes.active {
            set.push(("active", flag(active)));
        }
        self.set_on_client(client_id, set).await
    }

    async fn set_secret_hash(
        &self,
        client_id: &str,
        hash: &str,
        at: DateTime<Utc>,
    ) -> Result<bool, BoxError> {
        let set = vec![("secret_hash", text(hash)), ("updated_at", ts(at))];
        self.set_on_client(client_id, set).await
    }

    async fn delete_client(&self, client_id: &str) -> Result<bool, BoxError> {
        let codes = format!(
            "DELETE FROM {} WHERE client_id = {}",
            self.t("codes"),
            self.mark(1)
        );
        raw_execute_pool(&codes, vec![text(client_id)], &self.pool).await?;
        let sql = format!(
            "DELETE FROM {} WHERE client_id = {}",
            self.t("clients"),
            self.mark(1)
        );
        Ok(raw_execute_pool(&sql, vec![text(client_id)], &self.pool).await? > 0)
    }

    async fn insert_code(&self, c: &NewCode) -> Result<(), BoxError> {
        let sql = format!(
            "INSERT INTO {} ({CODE_COLS}) VALUES ({})",
            self.t("codes"),
            self.marks(11)
        );
        let binds = vec![
            text(&c.code_hash),
            text(&c.subject),
            text(&c.client_id),
            ts(c.created_at),
            ts(c.expires_at),
            text(&c.redirect_uri),
            text(&c.scope),
            opt_text(c.nonce.as_deref()),
            opt_text(c.code_challenge.as_deref()),
            opt_text(c.code_challenge_method.as_deref()),
            SqlValue::Null,
        ];
        raw_execute_pool(&sql, binds, &self.pool).await?;
        Ok(())
    }

    async fn code(&self, code_hash: &str, client_id: &str) -> Result<Option<Code>, BoxError> {
        let sql = format!(
            "SELECT {CODE_COLS} FROM {} WHERE code_hash = {} AND client_id = {}",
            self.t("codes"),
            self.mark(1),
            self.mark(2)
        );
        let rows: Vec<CodeRow> =
            raw_query_pool(&sql, vec![text(code_hash), text(client_id)], &self.pool).await?;
        Ok(rows.into_iter().next().map(code_of))
    }

    async fn spend_code(&self, code_hash: &str, at: DateTime<Utc>) -> Result<bool, BoxError> {
        let sql = format!(
            "UPDATE {} SET used_at = {} WHERE code_hash = {} AND used_at IS NULL",
            self.t("codes"),
            self.mark(1),
            self.mark(2)
        );
        Ok(raw_execute_pool(&sql, vec![ts(at), text(code_hash)], &self.pool).await? == 1)
    }

    async fn purge_codes(&self, now: DateTime<Utc>) -> Result<(), BoxError> {
        let sql = format!(
            "DELETE FROM {} WHERE used_at IS NOT NULL OR expires_at <= {}",
            self.t("codes"),
            self.mark(1)
        );
        raw_execute_pool(&sql, vec![ts(now)], &self.pool).await?;
        Ok(())
    }

    async fn insert_grant(&self, g: &Grant) -> Result<(), BoxError> {
        let sql = format!(
            "INSERT INTO {} ({GRANT_COLS}) VALUES ({})",
            self.t("grants"),
            self.marks(6)
        );
        let binds = vec![
            text(&g.token_id),
            text(&g.code_hash),
            text(&g.client_id),
            text(&g.subject),
            ts(g.expires_at),
            flag(g.revoked),
        ];
        raw_execute_pool(&sql, binds, &self.pool).await?;
        Ok(())
    }

    async fn revoke_grant(&self, code_hash: &str, client_id: &str) -> Result<bool, BoxError> {
        let sql = format!(
            "UPDATE {} SET revoked = 1 WHERE code_hash = {} AND client_id = {}",
            self.t("grants"),
            self.mark(1),
            self.mark(2)
        );
        let (pool, binds) = (self.pool.clone(), vec![text(code_hash), text(client_id)]);
        // The replay is answered 400, and under `atomic_requests` that rolls
        // the request back: the revocation commits on its own.
        let n = outside_atomic(async move { raw_execute_pool(&sql, binds, &pool).await }).await?;
        if n.is_some_and(|n| n > 0) {
            return Ok(true);
        }
        // Queued behind the request's transaction, or (MySQL counts only
        // changed rows) already revoked: look.
        let check = format!(
            "SELECT token_id FROM {} WHERE code_hash = {} AND client_id = {}",
            self.t("grants"),
            self.mark(1),
            self.mark(2)
        );
        let rows: Vec<(String,)> =
            raw_query_pool(&check, vec![text(code_hash), text(client_id)], &self.pool).await?;
        Ok(!rows.is_empty())
    }

    async fn grant(&self, token_id: &str) -> Result<Option<Grant>, BoxError> {
        let sql = format!(
            "SELECT {GRANT_COLS} FROM {} WHERE token_id = {}",
            self.t("grants"),
            self.mark(1)
        );
        let rows: Vec<GrantRow> = raw_query_pool(&sql, vec![text(token_id)], &self.pool).await?;
        Ok(rows.into_iter().next().map(|r| Grant {
            token_id: r.0,
            code_hash: r.1,
            client_id: r.2,
            subject: r.3,
            expires_at: time(r.4),
            revoked: r.5 != 0,
        }))
    }

    async fn purge_grants(&self, now: DateTime<Utc>) -> Result<(), BoxError> {
        let sql = format!(
            "DELETE FROM {} WHERE expires_at <= {}",
            self.t("grants"),
            self.mark(1)
        );
        raw_execute_pool(&sql, vec![ts(now)], &self.pool).await?;
        Ok(())
    }

    async fn keys(&self) -> Result<Vec<SigningKey>, BoxError> {
        let sql = format!(
            "SELECT {KEY_COLS} FROM {} ORDER BY created_at DESC, kid",
            self.t("keys")
        );
        let rows: Vec<KeyRow> = raw_query_pool(&sql, vec![], &self.pool).await?;
        Ok(rows.into_iter().map(key_of).collect())
    }

    async fn insert_key(&self, k: &SigningKey) -> Result<(), BoxError> {
        let sql = format!(
            "INSERT INTO {} ({KEY_COLS}) VALUES ({})",
            self.t("keys"),
            self.marks(7)
        );
        let binds = vec![
            text(&k.kid),
            text(&k.alg),
            text(&k.public_pem),
            SqlValue::String(k.public_jwk.to_string()),
            text(&k.sealed_private),
            ts(k.created_at),
            opt_ts(k.retired_at),
        ];
        raw_execute_pool(&sql, binds, &self.pool).await?;
        Ok(())
    }

    async fn retire_keys_except(&self, kid: &str, at: DateTime<Utc>) -> Result<(), BoxError> {
        let sql = format!(
            "UPDATE {} SET retired_at = {} WHERE kid <> {} AND retired_at IS NULL",
            self.t("keys"),
            self.mark(1),
            self.mark(2)
        );
        raw_execute_pool(&sql, vec![ts(at), text(kid)], &self.pool).await?;
        Ok(())
    }

    async fn delete_key(&self, kid: &str) -> Result<(), BoxError> {
        let sql = format!(
            "DELETE FROM {} WHERE kid = {}",
            self.t("keys"),
            self.mark(1)
        );
        raw_execute_pool(&sql, vec![text(kid)], &self.pool).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::SqlStore;

    #[test]
    fn ddl_cleans_the_prefix() {
        for sql in SqlStore::ddl("x; DROP TABLE users; --") {
            assert!(
                sql.starts_with("CREATE TABLE IF NOT EXISTS xDROPTABLEusers"),
                "{sql}"
            );
        }
    }
}
