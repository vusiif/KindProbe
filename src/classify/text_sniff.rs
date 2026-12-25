//! Bounded, non-recursive JSON and XML prefix sniffing for text classification.

use super::FileClass;

/// Maximum container nesting depth permitted by the JSON prefix state machine.
pub const JSON_MAX_DEPTH: usize = 64;

const UTF8_BOM: &[u8; 3] = b"\xEF\xBB\xBF";

#[inline]
fn skip_bom_and_ws(mut input: &[u8]) -> &[u8] {
    if let Some(rest) = input.strip_prefix(UTF8_BOM) {
        input = rest;
    }
    let start = input
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .unwrap_or(input.len());
    &input[start..]
}

/// Returns `true` when `head` (after optional UTF-8 BOM and ASCII whitespace) begins with `<?xml`.
#[inline]
pub fn is_xml_prefix(head: &[u8]) -> bool {
    skip_bom_and_ws(head).starts_with(b"<?xml")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Container {
    Object,
    Array,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NumPhase {
    AfterMinus,
    AfterZero,
    InInt,
    AfterDot,
    InFrac,
    AfterExp,
    AfterExpSign,
    InExp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Inside an array right after `[`: expects a value or `]`.
    ExpectArrayFirstOrEnd,
    /// Expects any JSON value (after `:` or array `,`).
    ExpectValue,
    /// Inside an object right after `{`: expects `"` (key) or `}`.
    ExpectKeyOrEnd,
    /// Inside an object after `,`: expects `"` (key).
    ExpectKey,
    /// Inside an object after a key string: expects `:`.
    ExpectColon,
    /// After completing a value: expects `,` or matching closing bracket.
    ExpectCommaOrEnd,
    /// Root container closed: only JSON whitespace is allowed.
    Done,
    /// Reading a JSON string literal.
    InString { is_key: bool },
    /// Immediately after `\` inside a JSON string.
    InStringEscape { is_key: bool },
    /// Reading remaining hex digits of `\uXXXX` inside a JSON string.
    InStringUnicode { is_key: bool, remaining: u8 },
    /// Reading a JSON number literal.
    InNumber(NumPhase),
    /// Reading remaining bytes of `true`, `false`, or `null`.
    InLiteral {
        expected: &'static [u8],
        next_idx: u8,
    },
}

#[inline]
const fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Validates whether `head` (after optional UTF-8 BOM and ASCII whitespace) is a valid prefix
/// of a JSON object or array containing at least one structural `,` or `:`, within nesting
/// depth [`JSON_MAX_DEPTH`].
///
/// Uses a non-recursive fixed-stack byte state machine with zero heap allocation.
pub fn is_json_prefix(head: &[u8]) -> bool {
    let slice = skip_bom_and_ws(head);
    let Some(&first) = slice.first() else {
        return false;
    };

    let mut stack = [Container::Object; JSON_MAX_DEPTH];
    let mut depth: usize = 1;
    let mut state = match first {
        b'{' => {
            stack[0] = Container::Object;
            State::ExpectKeyOrEnd
        }
        b'[' => {
            stack[0] = Container::Array;
            State::ExpectArrayFirstOrEnd
        }
        _ => return false,
    };

    let mut has_sep = false;
    let mut idx: usize = 1;

    while idx < slice.len() {
        let b = slice[idx];
        match state {
            State::InString { is_key } => {
                if b == b'"' {
                    state = if is_key {
                        State::ExpectColon
                    } else {
                        State::ExpectCommaOrEnd
                    };
                } else if b == b'\\' {
                    state = State::InStringEscape { is_key };
                } else if b < 0x20 {
                    return false;
                }
                idx += 1;
            }
            State::InStringEscape { is_key } => {
                match b {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        state = State::InString { is_key };
                    }
                    b'u' => {
                        state = State::InStringUnicode {
                            is_key,
                            remaining: 4,
                        };
                    }
                    _ => return false,
                }
                idx += 1;
            }
            State::InStringUnicode { is_key, remaining } => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
                if remaining <= 1 {
                    state = State::InString { is_key };
                } else {
                    state = State::InStringUnicode {
                        is_key,
                        remaining: remaining - 1,
                    };
                }
                idx += 1;
            }
            State::InLiteral { expected, next_idx } => {
                let pos = next_idx as usize;
                if b != expected[pos] {
                    return false;
                }
                if pos + 1 >= expected.len() {
                    state = State::ExpectCommaOrEnd;
                } else {
                    state = State::InLiteral {
                        expected,
                        next_idx: next_idx + 1,
                    };
                }
                idx += 1;
            }
            State::InNumber(phase) => match phase {
                NumPhase::AfterMinus => {
                    if b == b'0' {
                        state = State::InNumber(NumPhase::AfterZero);
                        idx += 1;
                    } else if (b'1'..=b'9').contains(&b) {
                        state = State::InNumber(NumPhase::InInt);
                        idx += 1;
                    } else {
                        return false;
                    }
                }
                NumPhase::AfterZero => match b {
                    b'.' => {
                        state = State::InNumber(NumPhase::AfterDot);
                        idx += 1;
                    }
                    b'e' | b'E' => {
                        state = State::InNumber(NumPhase::AfterExp);
                        idx += 1;
                    }
                    _ if is_json_ws(b) || matches!(b, b',' | b'}' | b']') => {
                        // Number ended; re-process delimiter in ExpectCommaOrEnd.
                        state = State::ExpectCommaOrEnd;
                    }
                    _ => return false,
                },
                NumPhase::InInt => match b {
                    b'0'..=b'9' => {
                        idx += 1;
                    }
                    b'.' => {
                        state = State::InNumber(NumPhase::AfterDot);
                        idx += 1;
                    }
                    b'e' | b'E' => {
                        state = State::InNumber(NumPhase::AfterExp);
                        idx += 1;
                    }
                    _ if is_json_ws(b) || matches!(b, b',' | b'}' | b']') => {
                        state = State::ExpectCommaOrEnd;
                    }
                    _ => return false,
                },
                NumPhase::AfterDot => {
                    if b.is_ascii_digit() {
                        state = State::InNumber(NumPhase::InFrac);
                        idx += 1;
                    } else {
                        return false;
                    }
                }
                NumPhase::InFrac => match b {
                    b'0'..=b'9' => {
                        idx += 1;
                    }
                    b'e' | b'E' => {
                        state = State::InNumber(NumPhase::AfterExp);
                        idx += 1;
                    }
                    _ if is_json_ws(b) || matches!(b, b',' | b'}' | b']') => {
                        state = State::ExpectCommaOrEnd;
                    }
                    _ => return false,
                },
                NumPhase::AfterExp => match b {
                    b'+' | b'-' => {
                        state = State::InNumber(NumPhase::AfterExpSign);
                        idx += 1;
                    }
                    b'0'..=b'9' => {
                        state = State::InNumber(NumPhase::InExp);
                        idx += 1;
                    }
                    _ => return false,
                },
                NumPhase::AfterExpSign => {
                    if b.is_ascii_digit() {
                        state = State::InNumber(NumPhase::InExp);
                        idx += 1;
                    } else {
                        return false;
                    }
                }
                NumPhase::InExp => match b {
                    b'0'..=b'9' => {
                        idx += 1;
                    }
                    _ if is_json_ws(b) || matches!(b, b',' | b'}' | b']') => {
                        state = State::ExpectCommaOrEnd;
                    }
                    _ => return false,
                },
            },
            State::ExpectKeyOrEnd => {
                if is_json_ws(b) {
                    idx += 1;
                } else if b == b'"' {
                    state = State::InString { is_key: true };
                    idx += 1;
                } else if b == b'}' {
                    depth -= 1;
                    state = if depth == 0 {
                        State::Done
                    } else {
                        State::ExpectCommaOrEnd
                    };
                    idx += 1;
                } else {
                    return false;
                }
            }
            State::ExpectKey => {
                if is_json_ws(b) {
                    idx += 1;
                } else if b == b'"' {
                    state = State::InString { is_key: true };
                    idx += 1;
                } else {
                    return false;
                }
            }
            State::ExpectColon => {
                if is_json_ws(b) {
                    idx += 1;
                } else if b == b':' {
                    has_sep = true;
                    state = State::ExpectValue;
                    idx += 1;
                } else {
                    return false;
                }
            }
            State::ExpectArrayFirstOrEnd | State::ExpectValue => {
                if is_json_ws(b) {
                    idx += 1;
                } else if b == b']' && state == State::ExpectArrayFirstOrEnd {
                    depth -= 1;
                    state = if depth == 0 {
                        State::Done
                    } else {
                        State::ExpectCommaOrEnd
                    };
                    idx += 1;
                } else {
                    match b {
                        b'{' => {
                            if depth >= JSON_MAX_DEPTH {
                                return false;
                            }
                            stack[depth] = Container::Object;
                            depth += 1;
                            state = State::ExpectKeyOrEnd;
                        }
                        b'[' => {
                            if depth >= JSON_MAX_DEPTH {
                                return false;
                            }
                            stack[depth] = Container::Array;
                            depth += 1;
                            state = State::ExpectArrayFirstOrEnd;
                        }
                        b'"' => {
                            state = State::InString { is_key: false };
                        }
                        b'-' => {
                            state = State::InNumber(NumPhase::AfterMinus);
                        }
                        b'0' => {
                            state = State::InNumber(NumPhase::AfterZero);
                        }
                        b'1'..=b'9' => {
                            state = State::InNumber(NumPhase::InInt);
                        }
                        b't' => {
                            state = State::InLiteral {
                                expected: b"true",
                                next_idx: 1,
                            };
                        }
                        b'f' => {
                            state = State::InLiteral {
                                expected: b"false",
                                next_idx: 1,
                            };
                        }
                        b'n' => {
                            state = State::InLiteral {
                                expected: b"null",
                                next_idx: 1,
                            };
                        }
                        _ => return false,
                    }
                    idx += 1;
                }
            }
            State::ExpectCommaOrEnd => {
                if is_json_ws(b) {
                    idx += 1;
                } else if b == b',' {
                    has_sep = true;
                    state = match stack[depth - 1] {
                        Container::Object => State::ExpectKey,
                        Container::Array => State::ExpectValue,
                    };
                    idx += 1;
                } else if (b == b'}' && stack[depth - 1] == Container::Object)
                    || (b == b']' && stack[depth - 1] == Container::Array)
                {
                    depth -= 1;
                    state = if depth == 0 {
                        State::Done
                    } else {
                        State::ExpectCommaOrEnd
                    };
                    idx += 1;
                } else {
                    return false;
                }
            }
            State::Done => {
                if is_json_ws(b) {
                    idx += 1;
                } else {
                    return false;
                }
            }
        }
    }

    has_sep
}

/// Classifies a text head buffer into [`FileClass::Structured`] (XML/JSON prefix) or
/// [`FileClass::SourceText`].
#[inline]
pub fn sniff_text_head(head: &[u8]) -> FileClass {
    if is_xml_prefix(head) || is_json_prefix(head) {
        FileClass::Structured
    } else {
        FileClass::SourceText
    }
}
