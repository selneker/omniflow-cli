use std::collections::BTreeMap;

use prsocial_contracts::{ExecContext, ExtractRequest, ExtractResponse, RuntimeError};
use scraper::{Html, Selector};

pub(crate) fn extract(
    ctx: &ExecContext,
    request: ExtractRequest,
) -> Result<ExtractResponse, RuntimeError> {
    ctx.check()?;
    let document = Html::parse_document(&request.html);
    let mut values = BTreeMap::new();
    let mut total_results = 0usize;

    for rule in request.rules {
        let selector = Selector::parse(&rule.selector)
            .map_err(|_| RuntimeError::invalid("extract-selector", "invalid CSS selector"))?;
        let mut rule_values = Vec::new();
        for element in document.select(&selector) {
            ctx.check()?;
            if total_results >= ctx.limits.max_extract_results {
                return Err(RuntimeError::TooLarge);
            }
            let value = element.text().collect::<String>();
            if value.len() > ctx.limits.max_extract_value_bytes {
                return Err(RuntimeError::TooLarge);
            }
            total_results += 1;
            rule_values.push(value);
        }
        values.insert(rule.name, rule_values);
    }

    Ok(ExtractResponse { values })
}

#[cfg(test)]
mod tests {
    use super::*;
    use prsocial_contracts::{
        ArtifactPolicy, CancelSignal, ExecContext, ExtractRule, NetworkPolicy, RuntimeLimits,
    };
    use std::time::{Duration, Instant};

    fn context(limits: RuntimeLimits) -> ExecContext {
        ExecContext::new(
            Instant::now() + Duration::from_secs(5),
            NetworkPolicy::default(),
            ArtifactPolicy::new(std::env::temp_dir()).unwrap(),
            limits,
            CancelSignal::never(),
        )
    }

    #[test]
    fn extracts_multiple_rules_and_limits() {
        let request = ExtractRequest {
            html: r#"<html><body><a href="/one"> Hello </a><a>World</a></body></html>"#.into(),
            rules: vec![ExtractRule {
                name: "links".into(),
                selector: "a".into(),
            }],
        };
        let result = extract(&context(RuntimeLimits::default()), request.clone()).unwrap();
        assert_eq!(result.values["links"], vec![" Hello ", "World"]);

        let tight = RuntimeLimits {
            max_extract_results: 1,
            ..RuntimeLimits::default()
        };
        let error = extract(&context(tight), request).unwrap_err();
        assert_eq!(error, RuntimeError::TooLarge);
    }

    #[test]
    fn rejects_bad_selector() {
        let request = ExtractRequest {
            html: "<p>x</p>".into(),
            rules: vec![ExtractRule {
                name: "x".into(),
                selector: "[[".into(),
            }],
        };
        assert!(extract(&context(RuntimeLimits::default()), request).is_err());
    }
}
