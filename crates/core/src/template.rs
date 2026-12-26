use std::collections::BTreeMap;
use std::fmt;

use prsocial_contracts::{SecretBytes, SecretString};
use serde_json::Value;

use crate::error::{CoreError, CoreResult};

#[derive(Clone, PartialEq, Eq)]
pub struct Rendered {
    text: String,
    secret: bool,
}

impl Rendered {
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            secret: false,
        }
    }

    pub fn secret(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            secret: true,
        }
    }

    pub fn expose(&self) -> &str {
        &self.text
    }

    pub fn is_secret(&self) -> bool {
        self.secret
    }

    pub fn into_secret_string(self) -> SecretString {
        SecretString::new(self.text)
    }

    pub fn into_secret_bytes(self) -> SecretBytes {
        SecretBytes::new(self.text.into_bytes())
    }
}

impl fmt::Debug for Rendered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.secret {
            f.write_str("[REDACTED]")
        } else {
            write!(f, "{:?}", self.text)
        }
    }
}

pub trait SecretProvider: Send + Sync {
    fn get(&self, name: &str) -> CoreResult<SecretString>;
}

/// Resolves `PRSOCIAL_SECRET_<NAME>` from the process environment. Secrets are
/// never written to SQLite, workflow JSON, logs, or diagnostics.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnvSecretProvider;

impl SecretProvider for EnvSecretProvider {
    fn get(&self, name: &str) -> CoreResult<SecretString> {
        validate_secret_name(name)?;
        let key = format!("PRSOCIAL_SECRET_{}", name.to_ascii_uppercase());
        match std::env::var(&key) {
            Ok(value) => Ok(SecretString::new(value)),
            Err(_) => Err(CoreError::SecretMissing(name.to_owned())),
        }
    }
}

/// Explicit in-memory provider for tests and embedding.
pub struct MapSecretProvider {
    values: BTreeMap<String, SecretString>,
}

impl Default for MapSecretProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MapSecretProvider {
    pub fn new() -> Self {
        Self {
            values: BTreeMap::new(),
        }
    }

    pub fn with_secret(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.values.insert(name.into(), SecretString::new(value));
        self
    }
}

impl fmt::Debug for MapSecretProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MapSecretProvider {{ entries: {} [REDACTED] }}",
            self.values.len()
        )
    }
}

impl SecretProvider for MapSecretProvider {
    fn get(&self, name: &str) -> CoreResult<SecretString> {
        validate_secret_name(name)?;
        self.values
            .get(name)
            .cloned()
            .ok_or_else(|| CoreError::SecretMissing(name.to_owned()))
    }
}

pub fn validate_secret_name(name: &str) -> CoreResult<()> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CoreError::InvalidInput(
            "secret name must be ASCII alphanumeric or '_'".to_owned(),
        ));
    }
    Ok(())
}

pub struct TemplateContext {
    pub input: Value,
    pub vars: BTreeMap<String, Rendered>,
    pub steps: BTreeMap<String, Value>,
}

impl TemplateContext {
    pub fn new(input: Value) -> Self {
        Self {
            input,
            vars: BTreeMap::new(),
            steps: BTreeMap::new(),
        }
    }

    pub fn insert_step_output(&mut self, step_id: &str, output: Value) {
        self.steps.insert(step_id.to_owned(), output);
    }
}

/// Expands `{{input.path}}`, `{{vars.name}}`, `{{steps.id.path}}`, and
/// `{{secret:NAME}}`. Errors only name the placeholder; they never include a
/// resolved secret or value.
pub fn render_template(
    template: &str,
    ctx: &TemplateContext,
    secrets: &dyn SecretProvider,
) -> CoreResult<Rendered> {
    let mut out = String::with_capacity(template.len());
    let mut secret = false;
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(CoreError::InvalidInput(
                "template has an unclosed '{{'".to_owned(),
            ));
        };
        let expr = after[..end].trim();
        if expr.contains("{{") {
            return Err(CoreError::InvalidInput(
                "template placeholders cannot be nested".to_owned(),
            ));
        }
        let rendered = resolve_placeholder(expr, ctx, secrets)?;
        secret |= rendered.secret;
        out.push_str(&rendered.text);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(Rendered { text: out, secret })
}

fn resolve_placeholder(
    expr: &str,
    ctx: &TemplateContext,
    secrets: &dyn SecretProvider,
) -> CoreResult<Rendered> {
    if expr.is_empty() {
        return Err(CoreError::InvalidInput(
            "template placeholder is empty".to_owned(),
        ));
    }
    if let Some(name) = expr.strip_prefix("secret:") {
        validate_secret_name(name)?;
        let secret = secrets.get(name)?;
        return Ok(Rendered::secret(secret.expose_secret().to_owned()));
    }
    let parts: Vec<&str> = expr.split('.').collect();
    match parts.first().copied() {
        Some("input") => {
            let value = lookup_path(&ctx.input, &parts[1..], expr)?;
            Ok(Rendered::plain(json_to_string(value)?))
        }
        Some("vars") => {
            if parts.len() != 2 {
                return Err(CoreError::InvalidInput(format!(
                    "invalid template reference '{expr}'"
                )));
            }
            ctx.vars
                .get(parts[1])
                .cloned()
                .ok_or_else(|| CoreError::InvalidInput(format!("missing variable '{}'", parts[1])))
        }
        Some("steps") => {
            if parts.len() < 2 {
                return Err(CoreError::InvalidInput(format!(
                    "invalid template reference '{expr}'"
                )));
            }
            let Some(step) = ctx.steps.get(parts[1]) else {
                return Err(CoreError::InvalidInput(format!(
                    "missing step output '{}'",
                    parts[1]
                )));
            };
            let value = lookup_path(step, &parts[2..], expr)?;
            Ok(Rendered::plain(json_to_string(value)?))
        }
        _ => Err(CoreError::InvalidInput(format!(
            "unknown template reference '{expr}'"
        ))),
    }
}

fn lookup_path<'a>(value: &'a Value, parts: &[&str], expr: &str) -> CoreResult<&'a Value> {
    let mut current = value;
    for part in parts {
        if part.is_empty() {
            return Err(CoreError::InvalidInput(format!(
                "invalid template reference '{expr}'"
            )));
        }
        current = match current {
            Value::Object(map) => map.get(*part).ok_or_else(|| {
                CoreError::InvalidInput(format!("missing template field '{part}' in '{expr}'"))
            })?,
            Value::Array(items) => {
                let index: usize = part.parse().map_err(|_| {
                    CoreError::InvalidInput(format!("invalid array index in '{expr}'"))
                })?;
                items.get(index).ok_or_else(|| {
                    CoreError::InvalidInput(format!("array index out of range in '{expr}'"))
                })?
            }
            _ => {
                return Err(CoreError::InvalidInput(format!(
                    "template reference '{expr}' traverses a scalar"
                )));
            }
        };
    }
    Ok(current)
}

fn json_to_string(value: &Value) -> CoreResult<String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Null => Ok("null".to_owned()),
        Value::Bool(flag) => Ok(flag.to_string()),
        Value::Number(number) => Ok(number.to_string()),
        Value::Array(_) | Value::Object(_) => Ok(serde_json::to_string(value)?),
    }
}
