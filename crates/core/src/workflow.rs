use std::collections::{BTreeMap, BTreeSet};

use prsocial_contracts::{HttpMethod, WorkflowNetworkConstraints};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

pub const MAX_SLEEP_MS: u64 = 60_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowDefinition {
    pub name: String,
    #[serde(default)]
    pub network: WorkflowNetworkConstraints,
    pub steps: Vec<StepDefinition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepDefinition {
    pub id: String,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    #[serde(flatten)]
    pub action: StepAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StepAction {
    Http(HttpStep),
    Browser(BrowserStep),
    Extract(ExtractStep),
    Assert(AssertStep),
    Sleep(SleepStep),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpMethodName {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl From<HttpMethodName> for HttpMethod {
    fn from(value: HttpMethodName) -> Self {
        match value {
            HttpMethodName::Get => Self::Get,
            HttpMethodName::Head => Self::Head,
            HttpMethodName::Post => Self::Post,
            HttpMethodName::Put => Self::Put,
            HttpMethodName::Patch => Self::Patch,
            HttpMethodName::Delete => Self::Delete,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpStep {
    pub method: HttpMethodName,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserStep {
    pub url: String,
    #[serde(default)]
    pub screenshot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractRuleSpec {
    pub name: String,
    pub selector: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractStep {
    pub source_step: String,
    pub rules: Vec<ExtractRuleSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertStep {
    pub actual: String,
    #[serde(default)]
    pub equals: Option<String>,
    #[serde(default)]
    pub contains: Option<String>,
    #[serde(default)]
    pub not_empty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SleepStep {
    pub millis: u64,
}

impl StepAction {
    pub fn is_side_effecting(&self) -> bool {
        match self {
            Self::Http(step) => !matches!(step.method, HttpMethodName::Get | HttpMethodName::Head),
            // Navigation can carry a live session and trigger server-side effects.
            Self::Browser(_) => true,
            Self::Extract(_) | Self::Assert(_) | Self::Sleep(_) => false,
        }
    }

    fn validate(&self, step_index: usize) -> CoreResult<()> {
        match self {
            Self::Http(step) => {
                if step.url.trim().is_empty() {
                    return Err(invalid_step(step_index, "http.url must not be empty"));
                }
                for (name, value) in &step.headers {
                    if name.trim().is_empty() || name.bytes().any(|b| b.is_ascii_control()) {
                        return Err(invalid_step(step_index, "http header name is invalid"));
                    }
                    if value.bytes().any(|b| b == b'\r' || b == b'\n') {
                        return Err(invalid_step(
                            step_index,
                            "http header value contains a newline",
                        ));
                    }
                }
            }
            Self::Browser(step) => {
                if step.url.trim().is_empty() {
                    return Err(invalid_step(step_index, "browser.url must not be empty"));
                }
            }
            Self::Extract(step) => {
                if !is_identifier(&step.source_step) {
                    return Err(invalid_step(step_index, "extract.source_step is invalid"));
                }
                if step.rules.is_empty() {
                    return Err(invalid_step(step_index, "extract.rules must not be empty"));
                }
                let mut names = BTreeSet::new();
                for rule in &step.rules {
                    if !is_identifier(&rule.name) || rule.selector.trim().is_empty() {
                        return Err(invalid_step(step_index, "extract rule is invalid"));
                    }
                    if !names.insert(rule.name.as_str()) {
                        return Err(invalid_step(
                            step_index,
                            "extract rule names must be unique",
                        ));
                    }
                }
            }
            Self::Assert(step) => {
                if step.actual.is_empty() {
                    return Err(invalid_step(step_index, "assert.actual must not be empty"));
                }
                let modes = usize::from(step.equals.is_some())
                    + usize::from(step.contains.is_some())
                    + usize::from(step.not_empty);
                if modes != 1 {
                    return Err(invalid_step(
                        step_index,
                        "assert must specify exactly one of equals, contains, or not_empty",
                    ));
                }
            }
            Self::Sleep(step) => {
                if step.millis > MAX_SLEEP_MS {
                    return Err(invalid_step(
                        step_index,
                        "sleep.millis must not exceed 60000",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl WorkflowDefinition {
    pub fn validate(&self) -> CoreResult<()> {
        let name = self.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(CoreError::InvalidInput(
                "workflow name must be 1..=128 characters".to_owned(),
            ));
        }
        if self.steps.is_empty() {
            return Err(CoreError::InvalidInput(
                "workflow must contain at least one step".to_owned(),
            ));
        }
        self.network
            .validate()
            .map_err(|err| CoreError::Policy(err.to_string()))?;
        let mut ids = BTreeSet::new();
        for (index, step) in self.steps.iter().enumerate() {
            if !is_identifier(&step.id) {
                return Err(invalid_step(
                    index,
                    "step id must be alphanumeric, '_' or '-'",
                ));
            }
            if !ids.insert(step.id.as_str()) {
                return Err(invalid_step(index, "step ids must be unique"));
            }
            for key in step.variables.keys() {
                if !is_identifier(key) {
                    return Err(invalid_step(index, "variable name is invalid"));
                }
            }
            step.action.validate(index)?;
        }
        Ok(())
    }

    pub fn has_side_effect(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.action.is_side_effecting())
    }
}

pub fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn invalid_step(index: usize, message: &str) -> CoreError {
    CoreError::InvalidInput(format!("step {index}: {message}"))
}
