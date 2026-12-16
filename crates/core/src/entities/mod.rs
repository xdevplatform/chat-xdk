//! Rich-text entity extraction (emails, URLs, hashtags, mentions, cashtags).
//!
//! All offsets are returned as half-open `[start, end)` ranges measured in
//! UTF-16 code units, matching [`EntityDescriptor`] and
//! [`crate::pipeline::build_thrift_entities`].

mod tlds;
mod unicode_tables;

use crate::types::EntityDescriptor;
use tlds::{ASCII_CTLDS, ASCII_GTLDS, IDN_CTLDS, IDN_GTLDS};
use unicode_tables::{in_ranges, HASHTAG_LETTERS_AND_MARKS, HASHTAG_NUMERALS, UNICODE_SEPARATORS};

/// Maximum supported URL length (including implicit `https://` protocol for
/// schemeless URLs).
const MAX_URL_LENGTH: usize = 4096;

/// Maximum path slug length for `t.co` URLs.
const MAX_TCO_SLUG_LENGTH: usize = 40;

/// Length of `"https://"` added when checking the length of schemeless URLs.
const URL_GROUP_PROTOCOL_LENGTH: usize = 8;

/// Indexed Unicode scalar value with its UTF-8 byte offset and UTF-16
/// code-unit offset.
#[derive(Clone, Copy, Debug)]
struct CharPos {
    byte: usize,
    utf16: usize,
    ch: char,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawKind {
    Email,
    Url,
    Hashtag,
    Mention,
    Cashtag,
    Timestamp,
}

impl RawKind {
    fn as_entity_type(self) -> Option<&'static str> {
        match self {
            RawKind::Email => Some("email"),
            RawKind::Url => Some("url"),
            RawKind::Hashtag => Some("hashtag"),
            RawKind::Mention => Some("mention"),
            RawKind::Cashtag => Some("cashtag"),
            RawKind::Timestamp => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RawEntity {
    start: usize,
    end: usize,
    kind: RawKind,
}

/// Extract rich-text entities (emails, URLs, hashtags, mentions, cashtags)
/// from `text`.
///
/// Returned [`EntityDescriptor`]s are sorted by `start` ascending, strictly
/// non-overlapping, and carry half-open `[start, end)` offsets in UTF-16 code
/// units on valid scalar-value boundaries.
pub fn extract_entities(text: &str) -> Vec<EntityDescriptor> {
    if text.is_empty() {
        return Vec::new();
    }

    let (chars, total_utf16) = index_chars(text);

    let mut extractor_entities = Vec::new();
    extractor_entities.extend(extract_urls(text, &chars, total_utf16));
    extractor_entities.extend(extract_hashtags(&chars, total_utf16));
    extractor_entities.extend(extract_mentions(&chars, total_utf16));
    extractor_entities.extend(extract_cashtags(&chars, total_utf16));
    extractor_entities.extend(extract_timestamps(&chars, total_utf16));
    remove_overlapping(&mut extractor_entities);

    let mut all = extract_emails(&chars, total_utf16);
    all.extend(
        extractor_entities
            .into_iter()
            .filter(|e| e.kind != RawKind::Timestamp),
    );
    remove_overlapping(&mut all);

    all.into_iter()
        .filter_map(|e| {
            let entity_type = e.kind.as_entity_type()?;
            let start = i32::try_from(e.start).ok()?;
            let end = i32::try_from(e.end).ok()?;
            Some(EntityDescriptor::new(start, end, entity_type))
        })
        .collect()
}

fn index_chars(text: &str) -> (Vec<CharPos>, usize) {
    let mut chars = Vec::with_capacity(text.len());
    let mut utf16 = 0usize;
    for (byte, ch) in text.char_indices() {
        chars.push(CharPos { byte, utf16, ch });
        utf16 += ch.len_utf16();
    }
    (chars, utf16)
}

#[inline]
fn utf16_at(chars: &[CharPos], idx: usize, total_utf16: usize) -> usize {
    if idx < chars.len() {
        chars[idx].utf16
    } else {
        total_utf16
    }
}

#[inline]
fn byte_at(chars: &[CharPos], idx: usize, text_len: usize) -> usize {
    if idx < chars.len() {
        chars[idx].byte
    } else {
        text_len
    }
}

/// Stable sort by `start` ascending, then drop any entity whose `start` is
/// strictly less than the previous kept entity's `end`.
fn remove_overlapping(entities: &mut Vec<RawEntity>) {
    entities.sort_by_key(|e| e.start);
    let mut write = 0usize;
    let mut prev_end: Option<usize> = None;
    for read in 0..entities.len() {
        let cur = entities[read];
        if let Some(pe) = prev_end {
            if pe > cur.start {
                continue;
            }
        }
        prev_end = Some(cur.end);
        entities[write] = cur;
        write += 1;
    }
    entities.truncate(write);
}

// ---------------------------------------------------------------------------
// Character predicates
// ---------------------------------------------------------------------------

#[inline]
fn is_ascii_word_email_local(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '_' | '%' | '-')
}

#[inline]
fn is_ascii_domain_alnum(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
}

#[inline]
fn is_ascii_domain_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '-'
}

#[inline]
fn is_ascii_mention_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

#[inline]
fn is_at_sign(ch: char) -> bool {
    ch == '@' || ch == '\u{FF20}'
}

#[inline]
fn is_hash_sign(ch: char) -> bool {
    ch == '#' || ch == '\u{FF03}'
}

#[inline]
fn is_ascii_whitespace_java(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

#[inline]
fn is_ascii_punct_java(ch: char) -> bool {
    ch.is_ascii_punctuation()
}

#[inline]
fn is_unicode_space(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{0085}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{180E}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

#[inline]
fn is_directional(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

#[inline]
fn is_latin_accent(ch: char) -> bool {
    matches!(
        ch,
        '\u{00C0}'..='\u{00D6}'
            | '\u{00D8}'..='\u{00F6}'
            | '\u{00F8}'..='\u{024F}'
            | '\u{0253}'
            | '\u{0254}'
            | '\u{0256}'
            | '\u{0257}'
            | '\u{0259}'
            | '\u{025B}'
            | '\u{0263}'
            | '\u{0268}'
            | '\u{026F}'
            | '\u{0272}'
            | '\u{0289}'
            | '\u{028B}'
            | '\u{02BB}'
            | '\u{0300}'..='\u{036F}'
            | '\u{1E00}'..='\u{1EFF}'
    )
}

#[inline]
fn is_cyrillic(ch: char) -> bool {
    matches!(ch, '\u{0400}'..='\u{04FF}')
}

#[inline]
fn is_hashtag_letter_or_mark(ch: char) -> bool {
    in_ranges(ch, HASHTAG_LETTERS_AND_MARKS)
}

#[inline]
fn is_hashtag_numeral(ch: char) -> bool {
    in_ranges(ch, HASHTAG_NUMERALS)
}

#[inline]
fn is_hashtag_special(ch: char) -> bool {
    matches!(
        ch,
        '_' | '\u{200C}'
            | '\u{200D}'
            | '\u{A67E}'
            | '\u{05BE}'
            | '\u{05F3}'
            | '\u{05F4}'
            | '\u{FF5E}'
            | '\u{301C}'
            | '\u{309B}'
            | '\u{309C}'
            | '\u{30A0}'
            | '\u{30FB}'
            | '\u{3003}'
            | '\u{0F0B}'
            | '\u{0F0C}'
            | '\u{00B7}'
    )
}

#[inline]
fn is_hashtag_letter_numeral(ch: char) -> bool {
    is_hashtag_letter_or_mark(ch) || is_hashtag_numeral(ch) || is_hashtag_special(ch)
}

#[inline]
fn is_url_valid_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || is_latin_accent(ch)
}

#[inline]
fn is_url_valid_preceding_char(ch: char) -> bool {
    if is_directional(ch) {
        return true;
    }
    !ch.is_ascii_alphanumeric()
        && !matches!(
            ch,
            '@' | '\u{FF20}' | '$' | '#' | '\u{FF03}' | '\u{FFFE}' | '\u{FFFF}'
        )
}

#[inline]
fn is_url_valid_unicode_char(ch: char) -> bool {
    if ch.is_ascii_punctuation() || is_ascii_whitespace_java(ch) {
        return false;
    }
    if matches!(ch, '\u{2000}'..='\u{206F}') {
        return false;
    }
    !in_ranges(ch, UNICODE_SEPARATORS)
}

#[inline]
fn is_url_general_path_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            '!' | '*'
                | '\''
                | ';'
                | ':'
                | '='
                | '+'
                | ','
                | '.'
                | '$'
                | '/'
                | '%'
                | '#'
                | '['
                | ']'
                | '-'
                | '\u{2013}'
                | '_'
                | '~'
                | '|'
                | '&'
                | '@'
        )
        || is_latin_accent(ch)
        || is_cyrillic(ch)
}

#[inline]
fn is_url_path_ending_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(ch, '=' | '_' | '#' | '/' | '-' | '+')
        || is_latin_accent(ch)
        || is_cyrillic(ch)
}

#[inline]
fn is_url_query_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            '!' | '?'
                | '*'
                | '\''
                | '('
                | ')'
                | ';'
                | ':'
                | '&'
                | '='
                | '+'
                | '$'
                | '/'
                | '%'
                | '#'
                | '['
                | ']'
                | '-'
                | '_'
                | '.'
                | ','
                | '~'
                | '|'
                | '@'
        )
}

#[inline]
fn is_url_query_ending_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '&' | '=' | '#' | '/')
}

#[inline]
fn starts_with_colon_slash_slash(chars: &[CharPos], idx: usize) -> bool {
    idx + 3 <= chars.len()
        && chars[idx].ch == ':'
        && chars[idx + 1].ch == '/'
        && chars[idx + 2].ch == '/'
}

// ---------------------------------------------------------------------------
// 1. Emails
// ---------------------------------------------------------------------------

/// Match `[a-zA-Z0-9+._%-]{1,256}@[a-zA-Z0-9][a-zA-Z0-9-]{0,64}(\.[a-zA-Z0-9][a-zA-Z0-9-]{1,63})+`.
fn extract_emails(chars: &[CharPos], total_utf16: usize) -> Vec<RawEntity> {
    if !chars.iter().any(|c| c.ch == '@') {
        return Vec::new();
    }

    let mut out = Vec::new();
    let n = chars.len();
    let mut pos = 0usize;

    while pos < n {
        if let Some(end) = match_email_at(chars, pos) {
            out.push(RawEntity {
                start: chars[pos].utf16,
                end: utf16_at(chars, end, total_utf16),
                kind: RawKind::Email,
            });
            pos = end;
        } else {
            pos += 1;
        }
    }

    out
}

fn match_email_at(chars: &[CharPos], start: usize) -> Option<usize> {
    let n = chars.len();
    if start >= n || !is_ascii_word_email_local(chars[start].ch) {
        return None;
    }

    let mut i = start;
    let max_local = (start + 256).min(n);
    while i < max_local && is_ascii_word_email_local(chars[i].ch) {
        i += 1;
    }
    if i >= n || chars[i].ch != '@' {
        return None;
    }

    let mut p = i + 1;
    if p >= n || !is_ascii_domain_alnum(chars[p].ch) {
        return None;
    }
    p += 1;
    let max_first_label = (p + 64).min(n);
    while p < max_first_label && is_ascii_domain_char(chars[p].ch) {
        p += 1;
    }

    let mut labels = 0usize;
    while p + 2 < n && chars[p].ch == '.' && is_ascii_domain_alnum(chars[p + 1].ch) {
        let mut q = p + 2;
        if !is_ascii_domain_char(chars[q].ch) {
            break;
        }
        let max_label = (p + 2 + 63).min(n);
        while q < max_label && is_ascii_domain_char(chars[q].ch) {
            q += 1;
        }
        labels += 1;
        p = q;
    }

    if labels >= 1 {
        Some(p)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// 2. Mentions and lists
// ---------------------------------------------------------------------------

/// Match `VALID_MENTION_OR_LIST` and reject `INVALID_MENTION_MATCH_END`.
fn extract_mentions(chars: &[CharPos], total_utf16: usize) -> Vec<RawEntity> {
    if !chars.iter().any(|c| is_at_sign(c.ch)) {
        return Vec::new();
    }

    let mut out = Vec::new();
    let n = chars.len();
    let mut pos = 0usize;

    while pos < n {
        if let Some((at_idx, end_idx)) = match_mention_at(chars, pos) {
            if !is_invalid_mention_match_end(chars, end_idx) {
                out.push(RawEntity {
                    start: chars[at_idx].utf16,
                    end: utf16_at(chars, end_idx, total_utf16),
                    kind: RawKind::Mention,
                });
            }
            pos = end_idx;
        } else {
            pos += 1;
        }
    }

    out
}

#[inline]
fn is_valid_mention_before_char(ch: char) -> bool {
    !ch.is_ascii_alphanumeric()
        && !matches!(
            ch,
            '_' | '!' | '#' | '$' | '%' | '&' | '*' | '@' | '\u{FF20}'
        )
}

#[inline]
fn is_valid_rt_before_char(ch: char) -> bool {
    !ch.is_ascii_alphanumeric() && !matches!(ch, '_' | '+' | '~' | '.' | '-')
}

/// Try matching `VALID_MENTION_OR_LIST` anchored at `pos`, preserving the
/// exact alternation order of group 1:
/// `[^a-z0-9_!#$%&*@＠] | ^ | (?:^|[^a-z0-9_+~.-])RT:?`.
fn match_mention_at(chars: &[CharPos], pos: usize) -> Option<(usize, usize)> {
    let n = chars.len();
    if pos >= n {
        return None;
    }

    // Branch 1: one preceding char not in [a-z0-9_!#$%&*@＠].
    if is_valid_mention_before_char(chars[pos].ch) {
        if let Some(m) = match_mention_body(chars, pos + 1) {
            return Some(m);
        }
    }

    // Branch 2: start of string.
    if pos == 0 {
        if let Some(m) = match_mention_body(chars, 0) {
            return Some(m);
        }
    }

    // Branch 3: (?:^|[^a-z0-9_+~.-])RT:?
    // Sub-branch 3a: ^RT:?
    if pos == 0 {
        if let Some(after_rt) = match_rt_prefix(chars, 0) {
            if let Some(m) = match_mention_body(chars, after_rt) {
                return Some(m);
            }
        }
    }
    // Sub-branch 3b: [^a-z0-9_+~.-]RT:?
    if is_valid_rt_before_char(chars[pos].ch) {
        if let Some(after_rt) = match_rt_prefix(chars, pos + 1) {
            if let Some(m) = match_mention_body(chars, after_rt) {
                return Some(m);
            }
        }
    }

    None
}

fn match_rt_prefix(chars: &[CharPos], idx: usize) -> Option<usize> {
    if idx + 2 > chars.len() {
        return None;
    }
    if chars[idx].ch.eq_ignore_ascii_case(&'r') && chars[idx + 1].ch.eq_ignore_ascii_case(&'t') {
        let next = idx + 2;
        if next < chars.len() && chars[next].ch == ':' {
            Some(next + 1)
        } else {
            Some(next)
        }
    } else {
        None
    }
}

/// Match `([@＠]+)([a-z0-9_]{1,20})(/[a-z][a-z0-9_-]{0,24})?` at `idx`.
/// Returns `(last_at_idx, match_end)`.
fn match_mention_body(chars: &[CharPos], idx: usize) -> Option<(usize, usize)> {
    let n = chars.len();
    if idx >= n || !is_at_sign(chars[idx].ch) {
        return None;
    }
    let mut i = idx;
    while i < n && is_at_sign(chars[i].ch) {
        i += 1;
    }
    let user_start = i;
    let at_idx = user_start - 1;
    let user_max = (user_start + 20).min(n);
    while i < user_max && is_ascii_mention_char(chars[i].ch) {
        i += 1;
    }
    if i == user_start {
        return None;
    }

    let mut end = i;
    if i + 2 <= n && chars[i].ch == '/' && chars[i + 1].ch.is_ascii_alphabetic() {
        let mut j = i + 2;
        let list_max = (i + 2 + 24).min(n);
        while j < list_max && (is_ascii_mention_char(chars[j].ch) || chars[j].ch == '-') {
            j += 1;
        }
        end = j;
    }

    Some((at_idx, end))
}

fn is_invalid_mention_match_end(chars: &[CharPos], idx: usize) -> bool {
    if idx >= chars.len() {
        return false;
    }
    let ch = chars[idx].ch;
    is_at_sign(ch) || is_latin_accent(ch) || starts_with_colon_slash_slash(chars, idx)
}

// ---------------------------------------------------------------------------
// 3. Hashtags
// ---------------------------------------------------------------------------

/// Match `VALID_HASHTAG` and reject `INVALID_HASHTAG_MATCH_END`.
fn extract_hashtags(chars: &[CharPos], total_utf16: usize) -> Vec<RawEntity> {
    if !chars.iter().any(|c| is_hash_sign(c.ch)) {
        return Vec::new();
    }

    let mut out = Vec::new();
    let n = chars.len();
    let mut pos = 0usize;

    while pos < n {
        if let Some((hash_idx, end_idx)) = match_hashtag_at(chars, pos) {
            if !is_invalid_hashtag_match_end(chars, end_idx) {
                out.push(RawEntity {
                    start: chars[hash_idx].utf16,
                    end: utf16_at(chars, end_idx, total_utf16),
                    kind: RawKind::Hashtag,
                });
            }
            pos = end_idx;
        } else {
            pos += 1;
        }
    }

    out
}

#[inline]
fn is_valid_hashtag_before_char(ch: char) -> bool {
    if matches!(ch, '\u{FE0E}' | '\u{FE0F}') {
        return true;
    }
    ch != '&' && !is_hashtag_letter_numeral(ch)
}

fn match_hashtag_at(chars: &[CharPos], pos: usize) -> Option<(usize, usize)> {
    let n = chars.len();
    if pos >= n {
        return None;
    }

    // Group 1: ^ | \uFE0E | \uFE0F | [^&<HASHTAG_LETTERS_NUMERALS>]
    if pos == 0 {
        if let Some(m) = match_hashtag_body(chars, 0) {
            return Some(m);
        }
    }
    if is_valid_hashtag_before_char(chars[pos].ch) {
        if let Some(m) = match_hashtag_body(chars, pos + 1) {
            return Some(m);
        }
    }

    None
}

fn match_hashtag_body(chars: &[CharPos], idx: usize) -> Option<(usize, usize)> {
    let n = chars.len();
    if idx >= n || !is_hash_sign(chars[idx].ch) {
        return None;
    }
    let body_start = idx + 1;
    if body_start >= n {
        return None;
    }
    // (?![\uFE0F\u20E3])
    if matches!(chars[body_start].ch, '\u{FE0F}' | '\u{20E3}') {
        return None;
    }

    let mut i = body_start;
    let mut has_letter = false;
    while i < n && is_hashtag_letter_numeral(chars[i].ch) {
        if is_hashtag_letter_or_mark(chars[i].ch) {
            has_letter = true;
        }
        i += 1;
    }
    if has_letter {
        Some((idx, i))
    } else {
        None
    }
}

fn is_invalid_hashtag_match_end(chars: &[CharPos], idx: usize) -> bool {
    if idx >= chars.len() {
        return false;
    }
    is_hash_sign(chars[idx].ch) || starts_with_colon_slash_slash(chars, idx)
}

// ---------------------------------------------------------------------------
// 4. Cashtags
// ---------------------------------------------------------------------------

/// Match `(^|UNICODE_SPACES|DIRECTIONAL)(\$)([a-z]{1,20}(?:[._][a-z]{1,2})?)(?=$|\s|\p{Punct})`.
fn extract_cashtags(chars: &[CharPos], total_utf16: usize) -> Vec<RawEntity> {
    if !chars.iter().any(|c| c.ch == '$') {
        return Vec::new();
    }

    let mut out = Vec::new();
    let n = chars.len();
    let mut pos = 0usize;

    while pos < n {
        if let Some((dollar_idx, end_idx)) = match_cashtag_at(chars, pos) {
            out.push(RawEntity {
                start: chars[dollar_idx].utf16,
                end: utf16_at(chars, end_idx, total_utf16),
                kind: RawKind::Cashtag,
            });
            pos = end_idx;
        } else {
            pos += 1;
        }
    }

    out
}

/// The 12-character directional sequence matched by cashtag and timestamp prefixes.
const DIRECTIONAL_SEQUENCE: [char; 12] = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

#[inline]
fn matches_directional_sequence(chars: &[CharPos], idx: usize) -> bool {
    idx + DIRECTIONAL_SEQUENCE.len() <= chars.len()
        && DIRECTIONAL_SEQUENCE
            .iter()
            .enumerate()
            .all(|(offset, &expected)| chars[idx + offset].ch == expected)
}

fn match_cashtag_at(chars: &[CharPos], pos: usize) -> Option<(usize, usize)> {
    let n = chars.len();
    if pos >= n {
        return None;
    }
    if pos == 0 {
        if let Some(m) = match_cashtag_body(chars, 0) {
            return Some(m);
        }
    }
    if is_unicode_space(chars[pos].ch) {
        if let Some(m) = match_cashtag_body(chars, pos + 1) {
            return Some(m);
        }
    }
    if matches_directional_sequence(chars, pos) {
        if let Some(m) = match_cashtag_body(chars, pos + DIRECTIONAL_SEQUENCE.len()) {
            return Some(m);
        }
    }
    None
}

fn match_cashtag_body(chars: &[CharPos], idx: usize) -> Option<(usize, usize)> {
    let n = chars.len();
    if idx >= n || chars[idx].ch != '$' {
        return None;
    }
    let start = idx + 1;
    let mut i = start;
    let max_letters = (start + 20).min(n);
    while i < max_letters && chars[i].ch.is_ascii_alphabetic() {
        i += 1;
    }
    if i == start {
        return None;
    }

    // Try with optional [._][a-z]{1,2} (greedy: 2 letters, then 1 letter), then without.
    if i + 2 <= n && matches!(chars[i].ch, '.' | '_') && chars[i + 1].ch.is_ascii_alphabetic() {
        if i + 3 <= n && chars[i + 2].ch.is_ascii_alphabetic() && is_cashtag_end_ok(chars, i + 3) {
            return Some((idx, i + 3));
        }
        if is_cashtag_end_ok(chars, i + 2) {
            return Some((idx, i + 2));
        }
    }

    // Backtrack over the main [a-z]{1,20} if needed? Since lookahead checks
    // $ | \s | \p{Punct} and an ASCII letter is none of those, backtracking
    // inside a contiguous run of letters can never satisfy the lookahead.
    if is_cashtag_end_ok(chars, i) {
        Some((idx, i))
    } else {
        None
    }
}

#[inline]
fn is_cashtag_end_ok(chars: &[CharPos], idx: usize) -> bool {
    if idx >= chars.len() {
        return true;
    }
    let ch = chars[idx].ch;
    is_ascii_whitespace_java(ch) || is_ascii_punct_java(ch)
}

// ---------------------------------------------------------------------------
// 5. Timestamps (used internally for overlap resolution before filtering)
// ---------------------------------------------------------------------------

/// Match `VALID_TIMESTAMP`.
fn extract_timestamps(chars: &[CharPos], total_utf16: usize) -> Vec<RawEntity> {
    if !chars.iter().any(|c| c.ch == ':') {
        return Vec::new();
    }

    let mut out = Vec::new();
    let n = chars.len();
    let mut pos = 0usize;

    while pos < n {
        if let Some((ts_start, ts_end)) = match_timestamp_at(chars, pos) {
            out.push(RawEntity {
                start: chars[ts_start].utf16,
                end: utf16_at(chars, ts_end, total_utf16),
                kind: RawKind::Timestamp,
            });
            pos = ts_end;
        } else {
            pos += 1;
        }
    }

    out
}

fn match_timestamp_at(chars: &[CharPos], pos: usize) -> Option<(usize, usize)> {
    let n = chars.len();
    if pos >= n {
        return None;
    }
    if pos == 0 {
        if let Some(m) = match_timestamp_body(chars, 0) {
            return Some(m);
        }
    }
    if is_unicode_space(chars[pos].ch) || chars[pos].ch == '(' {
        if let Some(m) = match_timestamp_body(chars, pos + 1) {
            return Some(m);
        }
    }
    if matches_directional_sequence(chars, pos) {
        if let Some(m) = match_timestamp_body(chars, pos + DIRECTIONAL_SEQUENCE.len()) {
            return Some(m);
        }
    }
    None
}

#[inline]
fn is_digit_0_5(ch: char) -> bool {
    matches!(ch, '0'..='5')
}

#[inline]
fn is_timestamp_end_ok(chars: &[CharPos], idx: usize) -> bool {
    if idx >= chars.len() {
        return true;
    }
    let ch = chars[idx].ch;
    if ch == ':' {
        return false;
    }
    is_ascii_whitespace_java(ch) || ch == ')' || is_ascii_punct_java(ch)
}

fn match_timestamp_body(chars: &[CharPos], idx: usize) -> Option<(usize, usize)> {
    let n = chars.len();
    if idx + 4 > n || !chars[idx].ch.is_ascii_digit() {
        return None;
    }

    // Branch 1: (\d|[0-5]\d):([0-5]\d)
    // Try single digit first (matches Java's \d|[0-5]\d alternation order).
    if chars[idx + 1].ch == ':'
        && idx + 4 <= n
        && is_digit_0_5(chars[idx + 2].ch)
        && chars[idx + 3].ch.is_ascii_digit()
        && is_timestamp_end_ok(chars, idx + 4)
    {
        return Some((idx, idx + 4));
    }
    if is_digit_0_5(chars[idx].ch)
        && chars[idx + 1].ch.is_ascii_digit()
        && idx + 5 <= n
        && chars[idx + 2].ch == ':'
        && is_digit_0_5(chars[idx + 3].ch)
        && chars[idx + 4].ch.is_ascii_digit()
        && is_timestamp_end_ok(chars, idx + 5)
    {
        return Some((idx, idx + 5));
    }

    // Branch 2: ([0]?[0-9]):[0-5]\d:([0-5]\d)
    // Greedy [0]? first: if leading '0' followed by digit + ':'.
    if chars[idx].ch == '0'
        && idx + 8 <= n
        && chars[idx + 1].ch.is_ascii_digit()
        && chars[idx + 2].ch == ':'
        && is_digit_0_5(chars[idx + 3].ch)
        && chars[idx + 4].ch.is_ascii_digit()
        && chars[idx + 5].ch == ':'
        && is_digit_0_5(chars[idx + 6].ch)
        && chars[idx + 7].ch.is_ascii_digit()
        && is_timestamp_end_ok(chars, idx + 8)
    {
        return Some((idx, idx + 8));
    }
    if idx + 7 <= n
        && chars[idx + 1].ch == ':'
        && is_digit_0_5(chars[idx + 2].ch)
        && chars[idx + 3].ch.is_ascii_digit()
        && chars[idx + 4].ch == ':'
        && is_digit_0_5(chars[idx + 5].ch)
        && chars[idx + 6].ch.is_ascii_digit()
        && is_timestamp_end_ok(chars, idx + 7)
    {
        return Some((idx, idx + 7));
    }

    None
}

// ---------------------------------------------------------------------------
// 6. URLs
// ---------------------------------------------------------------------------

struct UrlMatch {
    before_char: Option<char>,
    url_start: usize,
    url_end: usize,
    has_protocol: bool,
    domain_start: usize,
    domain_end: usize,
}

fn extract_urls(text: &str, chars: &[CharPos], total_utf16: usize) -> Vec<RawEntity> {
    if !chars.iter().any(|c| c.ch == '.') {
        return Vec::new();
    }

    let mut out = Vec::new();
    let n = chars.len();
    let mut pos = 0usize;

    while pos < n {
        if let Some(m) = match_url_at(text, chars, pos) {
            let next_pos = m.url_end;

            if !m.has_protocol {
                if let Some(before) = m.before_char {
                    if matches!(before, '-' | '_' | '.' | '/') {
                        pos = next_pos;
                        continue;
                    }
                }
            }

            let mut url_end = m.url_end;
            if let Some(tco) = match_tco_url(chars, m.url_start, url_end) {
                if tco.slug_len > MAX_TCO_SLUG_LENGTH {
                    pos = next_pos;
                    continue;
                }
                url_end = tco.end_idx;
            }

            let host_byte_start = chars[m.domain_start].byte;
            let host_byte_end = byte_at(chars, m.domain_end, text.len());
            let host_str = &text[host_byte_start..host_byte_end];

            let url_utf16_start = chars[m.url_start].utf16;
            let url_utf16_end = utf16_at(chars, url_end, total_utf16);
            let url_utf16_len = url_utf16_end - url_utf16_start;
            let host_utf16_len =
                utf16_at(chars, m.domain_end, total_utf16) - chars[m.domain_start].utf16;

            if is_valid_host_and_length(url_utf16_len, m.has_protocol, host_str, host_utf16_len) {
                out.push(RawEntity {
                    start: url_utf16_start,
                    end: url_utf16_end,
                    kind: RawKind::Url,
                });
            }

            pos = next_pos;
        } else {
            pos += 1;
        }
    }

    out
}

fn match_url_at(text: &str, chars: &[CharPos], pos: usize) -> Option<UrlMatch> {
    let n = chars.len();
    if pos >= n {
        return None;
    }

    // Group 2: URL_VALID_PRECEDING_CHARS = [^a-z0-9@＠$#＃\uFFFE\uFFFF] | DIRECTIONAL | ^
    // Branch A: single preceding char (tried before ^, matching Java's alternation order).
    if is_url_valid_preceding_char(chars[pos].ch) {
        if let Some(mut m) = match_url_body(text, chars, pos + 1) {
            m.before_char = Some(chars[pos].ch);
            return Some(m);
        }
    }

    // Branch B: start of string.
    if pos == 0 {
        if let Some(mut m) = match_url_body(text, chars, 0) {
            m.before_char = None;
            return Some(m);
        }
    }

    None
}

fn match_protocol(chars: &[CharPos], idx: usize) -> Option<usize> {
    let n = chars.len();
    if idx + 7 > n {
        return None;
    }
    if !(chars[idx].ch.eq_ignore_ascii_case(&'h')
        && chars[idx + 1].ch.eq_ignore_ascii_case(&'t')
        && chars[idx + 2].ch.eq_ignore_ascii_case(&'t')
        && chars[idx + 3].ch.eq_ignore_ascii_case(&'p'))
    {
        return None;
    }
    let mut i = idx + 4;
    if i < n && chars[i].ch.eq_ignore_ascii_case(&'s') {
        i += 1;
    }
    if i + 3 <= n && chars[i].ch == ':' && chars[i + 1].ch == '/' && chars[i + 2].ch == '/' {
        Some(i + 3)
    } else {
        None
    }
}

fn match_url_body(text: &str, chars: &[CharPos], url_start: usize) -> Option<UrlMatch> {
    let n = chars.len();
    if url_start >= n {
        return None;
    }

    let (domain_start, has_protocol) = match match_protocol(chars, url_start) {
        Some(after_proto) => (after_proto, true),
        None => (url_start, false),
    };

    let domain_end = match_url_domain(text, chars, domain_start, has_protocol)?;
    let mut i = domain_end;

    // Optional port: (?::([0-9]++))?
    if i + 2 <= n && chars[i].ch == ':' && chars[i + 1].ch.is_ascii_digit() {
        i += 2;
        while i < n && chars[i].ch.is_ascii_digit() {
            i += 1;
        }
    }

    // Optional path: (/(URL_VALID_PATH)*+)?
    if i < n && chars[i].ch == '/' {
        i += 1;
        while let Some(next_i) = match_url_path_unit(chars, i) {
            if next_i == i {
                break;
            }
            i = next_i;
        }
    }

    // Optional query string: (\?URL_VALID_URL_QUERY_CHARS* URL_VALID_URL_QUERY_ENDING_CHARS)?
    if i < n && chars[i].ch == '?' {
        let mut q = i + 1;
        let mut last_ending: Option<usize> = None;
        while q < n && is_url_query_char(chars[q].ch) {
            if is_url_query_ending_char(chars[q].ch) {
                last_ending = Some(q + 1);
            }
            q += 1;
        }
        if let Some(q_end) = last_ending {
            i = q_end;
        }
    }

    Some(UrlMatch {
        before_char: None,
        url_start,
        url_end: i,
        has_protocol,
        domain_start,
        domain_end,
    })
}

/// Match `URL_VALID_DOMAIN` at `start`.
fn match_url_domain(
    text: &str,
    chars: &[CharPos],
    start: usize,
    has_protocol: bool,
) -> Option<usize> {
    if let Some(end) = match_standard_domain(text, chars, start) {
        return Some(end);
    }

    if has_protocol {
        if let Some(end) = match_unicode_domain(text, chars, start) {
            return Some(end);
        }
    }

    None
}

/// Branch 1 of `URL_VALID_DOMAIN`:
/// `URL_VALID_SUBDOMAIN* URL_VALID_DOMAIN_NAME (GTLD | CCTLD | PUNYCODE)`.
fn match_standard_domain(text: &str, chars: &[CharPos], start: usize) -> Option<usize> {
    let n = chars.len();
    // Collect maximal chain of dot-terminated subdomain labels.
    // Each entry: (after_dot_idx, label_has_underscore).
    let mut labels: Vec<(usize, bool)> = Vec::new();
    let mut p = start;
    while p < n {
        if let Some((after_dot, has_underscore)) = match_subdomain_label(chars, p) {
            labels.push((after_dot, has_underscore));
            p = after_dot;
        } else {
            break;
        }
    }

    // Backtrack greedily from longest chain of labels down to 1 label.
    for &(after_dot, has_underscore) in labels.iter().rev() {
        // The final label before the TLD must match URL_VALID_DOMAIN_NAME (no '_').
        if has_underscore {
            continue;
        }
        if let Some(tld_end) = match_tld_or_punycode(text, chars, after_dot) {
            return Some(tld_end);
        }
    }

    None
}

/// Match `(?>(?:[C][C\-_]*)?[C]\.)` at `idx`.
/// Returns `(after_dot_idx, has_underscore)`.
fn match_subdomain_label(chars: &[CharPos], idx: usize) -> Option<(usize, bool)> {
    let n = chars.len();
    if idx >= n || !is_url_valid_char(chars[idx].ch) {
        return None;
    }
    let mut i = idx;
    let mut has_underscore = false;
    while i < n {
        let ch = chars[i].ch;
        if is_url_valid_char(ch) {
            i += 1;
        } else if ch == '-' {
            i += 1;
        } else if ch == '_' {
            has_underscore = true;
            i += 1;
        } else {
            break;
        }
    }
    // Label must end with a URL_VALID_CHAR immediately followed by '.'.
    if i > idx && i < n && chars[i].ch == '.' && is_url_valid_char(chars[i - 1].ch) {
        Some((i + 1, has_underscore))
    } else {
        None
    }
}

/// Branch 2 (second half) of `URL_VALID_DOMAIN`:
/// `URL_VALID_UNICODE_DOMAIN_NAME (URL_VALID_GTLD | URL_VALID_CCTLD)`.
fn match_unicode_domain(text: &str, chars: &[CharPos], start: usize) -> Option<usize> {
    let n = chars.len();
    if start >= n || !is_url_valid_unicode_char(chars[start].ch) {
        return None;
    }
    let mut i = start;
    while i < n && (is_url_valid_unicode_char(chars[i].ch) || chars[i].ch == '-') {
        i += 1;
    }
    if i > start && i < n && chars[i].ch == '.' && is_url_valid_unicode_char(chars[i - 1].ch) {
        let after_dot = i + 1;
        match_gtld_or_cctld(text, chars, after_dot)
    } else {
        None
    }
}

#[inline]
fn is_tld_boundary_ok(chars: &[CharPos], idx: usize) -> bool {
    if idx >= chars.len() {
        return true;
    }
    let ch = chars[idx].ch;
    !ch.is_ascii_alphanumeric() && !matches!(ch, '@' | '+' | '-')
}

fn match_tld_or_punycode(text: &str, chars: &[CharPos], idx: usize) -> Option<usize> {
    if let Some(end) = match_gtld_or_cctld(text, chars, idx) {
        return Some(end);
    }
    match_punycode_tld(chars, idx)
}

fn match_gtld_or_cctld(text: &str, chars: &[CharPos], idx: usize) -> Option<usize> {
    if let Some(end) = match_tld_list(text, chars, idx, ASCII_GTLDS, IDN_GTLDS) {
        return Some(end);
    }
    match_tld_list(text, chars, idx, ASCII_CTLDS, IDN_CTLDS)
}

fn match_tld_list(
    text: &str,
    chars: &[CharPos],
    idx: usize,
    ascii_list: &[&str],
    idn_list: &[&str],
) -> Option<usize> {
    let n = chars.len();
    if idx >= n {
        return None;
    }

    if chars[idx].ch.is_ascii() {
        // An ASCII TLD can only match up to a non-[a-z0-9@+-] boundary, and
        // every ASCII TLD consists purely of [a-z0-9].
        let mut end = idx;
        while end < n && chars[end].ch.is_ascii_alphanumeric() {
            end += 1;
        }
        if end == idx || !is_tld_boundary_ok(chars, end) {
            return None;
        }
        let len = end - idx;
        if len > 63 {
            return None;
        }
        let mut buf = [0u8; 63];
        for (k, c) in chars[idx..end].iter().enumerate() {
            buf[k] = (c.ch as u8).to_ascii_lowercase();
        }
        let candidate = std::str::from_utf8(&buf[..len]).ok()?;
        if ascii_list.binary_search(&candidate).is_ok() {
            return Some(end);
        }
        return None;
    }

    // Non-ASCII IDN TLD: check in exact list order (longer prefixes appear first).
    let rest = &text[chars[idx].byte..];
    for &tld in idn_list {
        if rest.starts_with(tld) {
            let tld_chars = tld.chars().count();
            let end = idx + tld_chars;
            if is_tld_boundary_ok(chars, end) {
                return Some(end);
            }
        }
    }
    None
}

/// Match `xn--[-0-9a-z]+` (case-insensitive ASCII).
fn match_punycode_tld(chars: &[CharPos], idx: usize) -> Option<usize> {
    let n = chars.len();
    if idx + 5 > n {
        return None;
    }
    if !(chars[idx].ch.eq_ignore_ascii_case(&'x')
        && chars[idx + 1].ch.eq_ignore_ascii_case(&'n')
        && chars[idx + 2].ch == '-'
        && chars[idx + 3].ch == '-')
    {
        return None;
    }
    let mut i = idx + 4;
    while i < n && (chars[i].ch.is_ascii_alphanumeric() || chars[i].ch == '-') {
        i += 1;
    }
    if i > idx + 4 {
        Some(i)
    } else {
        None
    }
}

/// Match `URL_BALANCED_PARENS` at `idx` (up to two nested levels of balanced
/// parentheses containing `URL_VALID_GENERAL_PATH_CHARS`).
fn match_balanced_parens(chars: &[CharPos], idx: usize) -> Option<usize> {
    let n = chars.len();
    if idx >= n || chars[idx].ch != '(' {
        return None;
    }

    // Branch 1: \( GENERAL+ \)
    let mut i = idx + 1;
    while i < n && is_url_general_path_char(chars[i].ch) {
        i += 1;
    }
    if i > idx + 1 && i < n && chars[i].ch == ')' {
        return Some(i + 1);
    }

    // Branch 2: \( GENERAL* \( GENERAL+ \) GENERAL* \)
    // At this point `i` has consumed maximal `GENERAL*` after outer `(`.
    if i < n && chars[i].ch == '(' {
        let mut j = i + 1;
        while j < n && is_url_general_path_char(chars[j].ch) {
            j += 1;
        }
        if j > i + 1 && j < n && chars[j].ch == ')' {
            let mut k = j + 1;
            while k < n && is_url_general_path_char(chars[k].ch) {
                k += 1;
            }
            if k < n && chars[k].ch == ')' {
                return Some(k + 1);
            }
        }
    }

    None
}

/// Match one `URL_VALID_PATH` unit greedily at `pos`.
fn match_url_path_unit(chars: &[CharPos], pos: usize) -> Option<usize> {
    let n = chars.len();
    if pos >= n {
        return None;
    }

    // Branch 1: GENERAL* (BALANCED_PARENS GENERAL*)* ENDING
    // Scan maximal alternating sequence of GENERAL chars and BALANCED_PARENS,
    // remembering the furthest valid ENDING boundary.
    let mut i = pos;
    let mut last_ending: Option<usize> = None;
    while i < n {
        if is_url_general_path_char(chars[i].ch) {
            if is_url_path_ending_char(chars[i].ch) {
                last_ending = Some(i + 1);
            }
            i += 1;
        } else if let Some(after_parens) = match_balanced_parens(chars, i) {
            last_ending = Some(after_parens);
            i = after_parens;
        } else {
            break;
        }
    }
    if let Some(end) = last_ending {
        return Some(end);
    }

    // Branch 2: @ GENERAL+ /
    if chars[pos].ch == '@' {
        let mut j = pos + 1;
        let mut last_slash: Option<usize> = None;
        while j < n && is_url_general_path_char(chars[j].ch) {
            if chars[j].ch == '/' && j > pos + 1 {
                last_slash = Some(j + 1);
            }
            j += 1;
        }
        if let Some(end) = last_slash {
            return Some(end);
        }
    }

    None
}

struct TcoMatch {
    slug_len: usize,
    end_idx: usize,
}

/// Match `^https?://t\.co/([a-z0-9]+)(?:\?<query_chars>*<query_ending>)?`
/// inside `chars[start..end]`.
fn match_tco_url(chars: &[CharPos], start: usize, end: usize) -> Option<TcoMatch> {
    let after_proto = match_protocol(chars, start)?;
    if after_proto + 5 > end {
        return None;
    }
    if !(chars[after_proto].ch.eq_ignore_ascii_case(&'t')
        && chars[after_proto + 1].ch == '.'
        && chars[after_proto + 2].ch.eq_ignore_ascii_case(&'c')
        && chars[after_proto + 3].ch.eq_ignore_ascii_case(&'o')
        && chars[after_proto + 4].ch == '/')
    {
        return None;
    }
    let slug_start = after_proto + 5;
    let mut i = slug_start;
    while i < end && chars[i].ch.is_ascii_alphanumeric() {
        i += 1;
    }
    if i == slug_start {
        return None;
    }
    let slug_len = i - slug_start;
    let mut tco_end = i;

    if i < end && chars[i].ch == '?' {
        let mut q = i + 1;
        let mut last_ending: Option<usize> = None;
        while q < end && is_url_query_char(chars[q].ch) {
            if is_url_query_ending_char(chars[q].ch) {
                last_ending = Some(q + 1);
            }
            q += 1;
        }
        if let Some(q_end) = last_ending {
            tco_end = q_end;
        }
    }

    Some(TcoMatch {
        slug_len,
        end_idx: tco_end,
    })
}

/// Validate host name via IDNA/Punycode ASCII conversion and `VALID_DOMAIN`
/// check, and enforce `MAX_URL_LENGTH`.
fn is_valid_host_and_length(
    original_url_utf16_len: usize,
    has_protocol: bool,
    original_host: &str,
    original_host_utf16_len: usize,
) -> bool {
    if original_host.is_empty() {
        return false;
    }
    let Some(punycode_host) = idn_to_ascii(original_host) else {
        return false;
    };
    if punycode_host.is_empty() {
        return false;
    }
    if !is_exact_valid_domain(&punycode_host) {
        return false;
    }

    let punycode_len = punycode_host.len();
    let url_len = original_url_utf16_len + punycode_len - original_host_utf16_len;
    let url_len_with_proto = url_len + if has_protocol { 0 } else { URL_GROUP_PROTOCOL_LENGTH };
    url_len_with_proto <= MAX_URL_LENGTH
}

/// Check that the entire ASCII/punycode `host` matches `URL_VALID_DOMAIN`
/// without a preceding `https?://` lookbehind.
fn is_exact_valid_domain(host: &str) -> bool {
    let (chars, _) = index_chars(host);
    match_standard_domain(host, &chars, 0) == Some(chars.len())
}

/// RFC 3490 / RFC 3492 ToASCII conversion for domain validation.
fn idn_to_ascii(host: &str) -> Option<String> {
    if host.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(host.len());
    for (idx, label) in host.split('.').enumerate() {
        if idx > 0 {
            out.push('.');
        }
        if label.is_empty() {
            return None;
        }
        if label.is_ascii() {
            if label.len() > 63 {
                return None;
            }
            out.push_str(label);
        } else {
            let folded: String = label
                .chars()
                .flat_map(|ch| {
                    let mapped = match ch {
                        '\u{FF01}'..='\u{FF5E}' => {
                            char::from((ch as u32 - 0xFF01 + 0x21) as u8)
                        }
                        '\u{3002}' | '\u{FF61}' => '.',
                        other => other,
                    };
                    mapped.to_lowercase()
                })
                .collect();
            if folded.is_ascii() {
                if folded.len() > 63 {
                    return None;
                }
                out.push_str(&folded);
            } else {
                let encoded = punycode_encode(&folded)?;
                let full_len = 4 + encoded.len();
                if full_len > 63 {
                    return None;
                }
                out.push_str("xn--");
                out.push_str(&encoded);
            }
        }
    }
    if out.len() > 255 {
        return None;
    }
    Some(out)
}

/// RFC 3492 Punycode encoder.
fn punycode_encode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;

    fn adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
        delta = if first_time { delta / DAMP } else { delta / 2 };
        delta += delta / num_points;
        let mut k = 0u32;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + ((BASE - TMIN + 1) * delta) / (delta + SKEW)
    }

    fn encode_digit(d: u32) -> char {
        if d < 26 {
            (b'a' + d as u8) as char
        } else {
            (b'0' + (d - 26) as u8) as char
        }
    }

    let cps: Vec<u32> = input.chars().map(|c| c as u32).collect();
    let mut output = String::new();
    for &cp in &cps {
        if cp < 128 {
            output.push(cp as u8 as char);
        }
    }
    let basic_count = output.len() as u32;
    let mut h = basic_count;
    if basic_count > 0 {
        output.push('-');
    }

    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;

    while (h as usize) < cps.len() {
        let m = cps.iter().copied().filter(|&cp| cp >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
        n = m;

        for &cp in &cps {
            if cp < n {
                delta = delta.checked_add(1)?;
            } else if cp == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + ((q - t) % (BASE - t));
                    output.push(encode_digit(digit));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(encode_digit(q));
                bias = adapt(delta, h + 1, h == basic_count);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }

    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::build_thrift_entities;

    #[test]
    fn empty_and_plain_text() {
        assert!(extract_entities("").is_empty());
        assert!(extract_entities("hello world").is_empty());
        assert!(extract_entities("12345 67890").is_empty());
    }

    #[test]
    fn utf16_surrogate_pair_offsets_and_validation() {
        let samples = [
            "😂 @alex",
            "test 🧑‍🚀 @alex",
            "🧑‍🧑‍🧒‍🧒 @alex",
            "こんにちは https://x.com 😀 https://www.amazon.com",
            "🎉 #hashtag $AAPL alice@example.com @bob",
        ];
        for text in samples {
            let entities = extract_entities(text);
            assert!(!entities.is_empty(), "expected entities for {text:?}");
            // Every extracted entity must pass Thrift offset + surrogate validation.
            build_thrift_entities(&entities, Some(text))
                .unwrap_or_else(|e| panic!("validation failed for {text:?}: {e}"));
            // Sorted and strictly non-overlapping.
            for pair in entities.windows(2) {
                assert!(
                    pair[0].end <= pair[1].start,
                    "overlap in {text:?}: {:?} vs {:?}",
                    pair[0],
                    pair[1]
                );
            }
        }
    }

    #[test]
    fn differential_corpus_matches_exactly() {
        let corpus_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/entity_extraction_corpus.json"
        );
        let raw = std::fs::read_to_string(corpus_path)
            .expect("entity_extraction_corpus.json fixture must exist");
        let cases: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        let list = cases["cases"].as_array().expect("cases array");
        assert!(
            list.len() >= 100,
            "expected a comprehensive corpus, got {} cases",
            list.len()
        );

        let mut failures = Vec::new();
        for case in list {
            let id = case["id"].as_str().unwrap_or("<unnamed>");
            let text = case["text"].as_str().expect("text string");
            let expected: Vec<EntityDescriptor> = case["expected"]
                .as_array()
                .expect("expected array")
                .iter()
                .map(|e| {
                    EntityDescriptor::new(
                        e["start"].as_i64().unwrap() as i32,
                        e["end"].as_i64().unwrap() as i32,
                        e["type"].as_str().unwrap(),
                    )
                })
                .collect();

            let actual = extract_entities(text);

            // Invariants: valid Thrift offsets, sorted, non-overlapping.
            build_thrift_entities(&actual, Some(text))
                .unwrap_or_else(|e| panic!("case {id} failed build_thrift_entities: {e}"));
            for pair in actual.windows(2) {
                assert!(
                    pair[0].end <= pair[1].start,
                    "case {id} produced overlapping entities: {:?} vs {:?}",
                    pair[0],
                    pair[1]
                );
            }

            if actual != expected {
                failures.push(format!(
                    "case {id:?} (text={text:?}):\n  expected: {expected:?}\n  actual:   {actual:?}"
                ));
            }
        }

        assert!(
            failures.is_empty(),
            "{} / {} corpus cases differed:\n{}",
            failures.len(),
            list.len(),
            failures.join("\n")
        );
    }
}
