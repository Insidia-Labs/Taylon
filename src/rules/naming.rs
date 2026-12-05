//! Matching words inside identifiers, for rules that judge a value by the
//! name it is bound to.

/// Split an identifier into lowercase words on `_`, `-`, `.` and case
/// changes: `apiKey`, `API_KEY`, `api-key` and `APIKey` all give
/// `["api", "key"]`.
pub fn words(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            flush(&mut current, &mut out);
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1);
        let lower_to_upper =
            c.is_uppercase() && prev.is_some_and(|p| p.is_lowercase() || p.is_ascii_digit());
        // The last capital of an acronym starts a new word: `APIKey`.
        let acronym_end = c.is_uppercase()
            && prev.is_some_and(char::is_uppercase)
            && next.is_some_and(|n| n.is_lowercase());
        if lower_to_upper || acronym_end {
            flush(&mut current, &mut out);
        }
        current.extend(c.to_lowercase());
    }
    flush(&mut current, &mut out);
    out
}

fn flush(current: &mut String, out: &mut Vec<String>) {
    if !current.is_empty() {
        out.push(std::mem::take(current));
    }
}

/// True when a word of `vocabulary` appears in `name` as a whole word, as
/// two adjacent words joined (`api` + `key` = `apikey`), or plural.
/// `tokenizer` and `footprint` do not contain `token` or `otp`.
pub fn has_word(name: &str, vocabulary: &[&str]) -> bool {
    let ws = words(name);
    let pairs = ws.windows(2).map(|p| format!("{}{}", p[0], p[1]));
    ws.iter().cloned().chain(pairs).any(|w| {
        let singular = w.strip_suffix('s').unwrap_or(&w);
        vocabulary.contains(&w.as_str()) || vocabulary.contains(&singular)
    })
}

/// The last word of `name`, lowercased.
pub fn last_word(name: &str) -> Option<String> {
    words(name).pop()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_identifiers_into_words() {
        assert_eq!(words("apiKey"), ["api", "key"]);
        assert_eq!(words("API_KEY"), ["api", "key"]);
        assert_eq!(words("api-key"), ["api", "key"]);
        assert_eq!(words("APIKey"), ["api", "key"]);
        assert_eq!(words("oauth2Token"), ["oauth2", "token"]);
        assert_eq!(words("self.auth_token"), ["self", "auth", "token"]);
    }

    #[test]
    fn matches_whole_words_only() {
        let vocab = &["token", "apikey", "otp"];
        assert!(has_word("resetToken", vocab));
        assert!(has_word("API_KEY", vocab));
        assert!(has_word("refresh_tokens", vocab));
        assert!(!has_word("tokenizer", vocab));
        assert!(!has_word("footprint", vocab));
    }
}
