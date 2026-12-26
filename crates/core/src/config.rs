use prsocial_contracts::NetworkPolicy;

pub const DEFAULT_TIMEOUT_MS: u64 = 300_000;
pub const MAX_TIMEOUT_MS: u64 = 86_400_000;
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// Trusted network base. Workflows can only narrow it. Default is deny-all.
    pub trusted_network: NetworkPolicy,
    pub default_timeout_ms: u64,
    pub default_max_attempts: u32,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            trusted_network: NetworkPolicy::deny_all(),
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            default_max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }
}

impl CoreConfig {
    pub fn with_trusted_network(mut self, policy: NetworkPolicy) -> Self {
        self.trusted_network = policy;
        self
    }

    pub fn with_default_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.default_timeout_ms = timeout_ms;
        self
    }

    pub fn with_default_max_attempts(mut self, max_attempts: u32) -> Self {
        self.default_max_attempts = max_attempts;
        self
    }
}
