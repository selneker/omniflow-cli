use encoding_rs::Encoding;
use prsocial_contracts::{
    ExecContext, ExtractMode, ExtractResult, RuntimeError, RuntimeErrorKind,
};
use scraper::{Html, Selector};
use std::time::Instant;

pub(crate) fn extract_html(
    body: &[u8],
    content_type: Option<&str>,
    selector: &str,
    mode: ExtractMode,
    ctx: &ExecContext,
) -> Result<ExtractResult, RuntimeError> {
    check_control(ctx)?;
    let max_bytes = usize::try_from(ctx.limits.max_response_bytes).unwrap_or(usize::MAX);
    extract_html_with_limit(body, content_type, selector, mode, max_bytes)
}

fn extract_html_with_limit(
    body: &[u8],
    content_type: Option<&str>,
    selector: &str,
    mode: ExtractMode,
    max_bytes: usize,
) -> Result<ExtractResult, RuntimeError> {
    let selector = Selector::parse(selector)
        .map_err(|_| invalid("invalid CSS selector"))?;
    let encoding = charset_from_content_type(content_type)
        .and_then(|label| Encoding::for_label(label.as_bytes()))
        .unwrap_or(encoding_rs::UTF_8);
    let (decoded, _, _) = encoding.decode(body);
    let document = Html::parse_document(&decoded);
    let mut values = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;

    for element in document.select(&selector) {
        let value = match &mode {
            ExtractMode::Text => element.text().collect::<String>(),
            ExtractMode::Html => element.html(),
            ExtractMode::Attribute(name) => match element.value().attr(name) {
                Some(value) => value.to_owned(),
                None => continue,
            },
        };
        if total >= max_bytes {
            truncated = true;
            break;
        }
        let remaining = max_bytes - total;
        if value.len() > remaining {
            let end = floor_char_boundary(&value, remaining);
            values.push(value[..end].to_owned());
            truncated = true;
            break;
        }
        total += value.len();
        values.push(value);
    }
    Ok(ExtractResult { values, truncated })
}

fn charset_from_content_type(content_type: Option<&str>) -> Option<&str> {
    content_type?.split(';').find_map(|part| {
        let (name, value) = part.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| value.trim().trim_matches('"'))
            .filter(|value| !value.is_empty())
    })
}

fn floor_char_boundary(value: &str, mut index: usize) -> usize {
    index = index.min(value.len());
    while index > 0 && !value.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn check_control(ctx: &ExecContext) -> Result<(), RuntimeError> {
    if ctx.cancel.is_cancelled() {
        return Err(RuntimeError::new(
            RuntimeErrorKind::Cancelled,
            "operation cancelled",
            false,
        ));
    }
    if Instant::now() >= ctx.deadline {
        return Err(RuntimeError::new(
            RuntimeErrorKind::DeadlineExceeded,
            "step deadline exceeded",
            false,
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> RuntimeError {
    RuntimeError::new(RuntimeErrorKind::InvalidInput, message, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_text_html_and_attribute() {
        let body = br#"<html><body><a id="x" href="/one"> Hello </a><a>World</a></body></html>"#;
        let text = extract_html_with_limit(body, Some("text/html; charset=utf-8"), "a", ExtractMode::Text, 1024).unwrap();
        assert_eq!(text.values, vec![" Hello ", "World"]);
        let html = extract_html_with_limit(body, None, "a", ExtractMode::Html, 1024).unwrap();
        assert!(html.values[0].contains("href=\"/one\""));
        let attr = extract_html_with_limit(body, None, "a", ExtractMode::Attribute("href".into()), 1024).unwrap();
        assert_eq!(attr.values, vec!["/one"]);
    }

    #[test]
    fn truncates_without_breaking_utf8_or_panicking_on_bad_html() {
        let body = "<p>ééé</p><broken".as_bytes();
        let result = extract_html_with_limit(body, None, "p", ExtractMode::Text, 3).unwrap();
        assert!(result.truncated);
        assert_eq!(result.values.concat(), "é");
    }

    #[test]
    fn rejects_bad_selector() {
        assert!(extract_html_with_limit(b"<p>x</p>", None, "[[", ExtractMode::Text, 1024).is_err());
    }
}
