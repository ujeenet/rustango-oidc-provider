//! A [`Store`] in memory: for tests, demos and single-process tools.
//! Everything is lost when the process ends.

use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::error::BoxError;
use crate::store::{Client, Code, Grant, NewCode, SigningKey, Store};
use crate::types::ClientUpdate;

#[derive(Default)]
struct Data {
    clients: Vec<Client>,
    codes: Vec<Code>,
    grants: Vec<Grant>,
    keys: Vec<SigningKey>,
}

/// One tenant's storage in memory. Clones share the same data.
#[derive(Clone, Default)]
pub struct MemoryStore(Arc<Mutex<Data>>);

impl MemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn data(&self) -> MutexGuard<'_, Data> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Change one client in place; `false` when there is none.
    fn edit_client(&self, client_id: &str, f: impl FnOnce(&mut Client)) -> bool {
        let mut d = self.data();
        let found = d.clients.iter_mut().find(|c| c.client_id == client_id);
        found.map(f).is_some()
    }

    /// Change stored codes in place, for tests (an expired code, a race).
    pub fn edit_codes(&self, f: impl FnOnce(&mut Vec<Code>)) {
        f(&mut self.data().codes);
    }

    /// The stored codes, for tests.
    #[must_use]
    pub fn codes(&self) -> Vec<Code> {
        self.data().codes.clone()
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn clients(&self) -> Result<Vec<Client>, BoxError> {
        let mut all = self.data().clients.clone();
        all.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        Ok(all)
    }

    async fn client(&self, client_id: &str) -> Result<Option<Client>, BoxError> {
        Ok(self
            .data()
            .clients
            .iter()
            .find(|c| c.client_id == client_id)
            .cloned())
    }

    async fn insert_client(&self, client: &Client) -> Result<bool, BoxError> {
        let mut d = self.data();
        if d.clients.iter().any(|c| c.client_id == client.client_id) {
            return Ok(false);
        }
        d.clients.push(client.clone());
        Ok(true)
    }

    async fn update_client(
        &self,
        client_id: &str,
        changes: &ClientUpdate,
        at: DateTime<Utc>,
    ) -> Result<bool, BoxError> {
        Ok(self.edit_client(client_id, |c| {
            if let Some(name) = &changes.name {
                c.name.clone_from(name);
            }
            if let Some(uris) = &changes.redirect_uris {
                c.redirect_uris.clone_from(uris);
            }
            if let Some(scopes) = &changes.allowed_scopes {
                c.allowed_scopes.clone_from(scopes);
            }
            if let Some(active) = changes.active {
                c.active = active;
            }
            c.updated_at = at;
        }))
    }

    async fn set_secret_hash(
        &self,
        client_id: &str,
        hash: &str,
        at: DateTime<Utc>,
    ) -> Result<bool, BoxError> {
        Ok(self.edit_client(client_id, |c| {
            c.secret_hash = Some(hash.to_owned());
            c.updated_at = at;
        }))
    }

    async fn delete_client(&self, client_id: &str) -> Result<bool, BoxError> {
        let mut d = self.data();
        let before = d.clients.len();
        d.clients.retain(|c| c.client_id != client_id);
        d.codes.retain(|c| c.client_id != client_id);
        Ok(d.clients.len() != before)
    }

    async fn insert_code(&self, code: &NewCode) -> Result<(), BoxError> {
        self.data().codes.push(Code {
            code_hash: code.code_hash.clone(),
            subject: code.subject.clone(),
            client_id: code.client_id.clone(),
            created_at: code.created_at,
            expires_at: code.expires_at,
            redirect_uri: Some(code.redirect_uri.clone()),
            scope: Some(code.scope.clone()),
            nonce: code.nonce.clone(),
            code_challenge: code.code_challenge.clone(),
            code_challenge_method: code.code_challenge_method.clone(),
            used_at: None,
        });
        Ok(())
    }

    async fn code(&self, code_hash: &str, client_id: &str) -> Result<Option<Code>, BoxError> {
        Ok(self
            .data()
            .codes
            .iter()
            .find(|c| c.code_hash == code_hash && c.client_id == client_id)
            .cloned())
    }

    async fn spend_code(&self, code_hash: &str, at: DateTime<Utc>) -> Result<bool, BoxError> {
        let mut d = self.data();
        match d
            .codes
            .iter_mut()
            .find(|c| c.code_hash == code_hash && c.used_at.is_none())
        {
            Some(c) => {
                c.used_at = Some(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn purge_codes(&self, now: DateTime<Utc>) -> Result<(), BoxError> {
        self.data()
            .codes
            .retain(|c| c.used_at.is_none() && c.expires_at > now);
        Ok(())
    }

    async fn insert_grant(&self, grant: &Grant) -> Result<(), BoxError> {
        self.data().grants.push(grant.clone());
        Ok(())
    }

    async fn revoke_grant(&self, code_hash: &str, client_id: &str) -> Result<bool, BoxError> {
        let mut found = false;
        for g in &mut self.data().grants {
            if g.code_hash == code_hash && g.client_id == client_id {
                g.revoked = true;
                found = true;
            }
        }
        Ok(found)
    }

    async fn grant(&self, token_id: &str) -> Result<Option<Grant>, BoxError> {
        Ok(self
            .data()
            .grants
            .iter()
            .find(|g| g.token_id == token_id)
            .cloned())
    }

    async fn purge_grants(&self, now: DateTime<Utc>) -> Result<(), BoxError> {
        self.data().grants.retain(|g| g.expires_at > now);
        Ok(())
    }

    async fn keys(&self) -> Result<Vec<SigningKey>, BoxError> {
        let mut all = self.data().keys.clone();
        all.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(all)
    }

    async fn insert_key(&self, key: &SigningKey) -> Result<(), BoxError> {
        self.data().keys.push(key.clone());
        Ok(())
    }

    async fn retire_keys_except(&self, kid: &str, at: DateTime<Utc>) -> Result<(), BoxError> {
        for k in &mut self.data().keys {
            if k.kid != kid && k.retired_at.is_none() {
                k.retired_at = Some(at);
            }
        }
        Ok(())
    }

    async fn delete_key(&self, kid: &str) -> Result<(), BoxError> {
        self.data().keys.retain(|k| k.kid != kid);
        Ok(())
    }
}
