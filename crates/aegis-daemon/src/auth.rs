//! Multi-tenant API-Key authentication, per-tenant resource quotas, and rate limiting.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantQuota {
    pub tenant_id: String,
    pub max_active_sandboxes: usize,
    pub max_total_memory_mb: u64,
    pub rate_limit_rps: u32,
}

impl Default for TenantQuota {
    fn default() -> Self {
        Self {
            tenant_id: "default".to_string(),
            max_active_sandboxes: 32,
            max_total_memory_mb: 2048,
            rate_limit_rps: 500,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("missing or invalid Bearer API key")]
    Unauthorized,
    #[error("cross-tenant access denied for sandbox `{0}`")]
    Forbidden(String),
    #[error("tenant quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("rate limit exceeded ({0} req/s)")]
    RateLimited(u32),
}

struct RateWindow {
    window_start: Instant,
    count_in_window: u32,
}

pub struct TenantAuthRegistry {
    keys_to_quotas: HashMap<String, TenantQuota>,
    rate_windows: Mutex<HashMap<String, RateWindow>>,
}

impl TenantAuthRegistry {
    pub fn new(tenants: Vec<(String, TenantQuota)>) -> Self {
        let mut keys_to_quotas = HashMap::new();
        for (api_key, quota) in tenants {
            keys_to_quotas.insert(api_key, quota);
        }
        Self {
            keys_to_quotas,
            rate_windows: Mutex::new(HashMap::new()),
        }
    }

    pub fn authenticate_bearer(&self, auth_header: Option<&str>) -> Result<TenantQuota, AuthError> {
        let raw = auth_header.ok_or(AuthError::Unauthorized)?;
        let token = raw
            .strip_prefix("Bearer ")
            .or_else(|| raw.strip_prefix("bearer "))
            .ok_or(AuthError::Unauthorized)?
            .trim();
        let quota = self
            .keys_to_quotas
            .get(token)
            .cloned()
            .ok_or(AuthError::Unauthorized)?;

        let mut windows = self.rate_windows.lock();
        let now = Instant::now();
        let entry = windows
            .entry(quota.tenant_id.clone())
            .or_insert(RateWindow {
                window_start: now,
                count_in_window: 0,
            });
        if now.duration_since(entry.window_start) >= Duration::from_secs(1) {
            entry.window_start = now;
            entry.count_in_window = 0;
        }
        entry.count_in_window += 1;
        if entry.count_in_window > quota.rate_limit_rps {
            return Err(AuthError::RateLimited(quota.rate_limit_rps));
        }

        Ok(quota)
    }
}
