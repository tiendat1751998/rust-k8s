//! Fail-closed stateful streaming SQL / `COPY ... FROM stdin` scanner for `psql` database restores.
//!
//! Aligned strictly with PostgreSQL's `psqlscan.l` lexer rules:
//! - Blocks all unquoted/uncommented backslash meta-commands (`\!`, `\g |`, `\o |`, `\copy`, `\i`, `\w`, etc.).
//! - Rejects bare `\r` outside quotes/`InCopyData` (matching `psqlscan.l` `non_newline [^\n\r]`).
//! - Uses exact `psqlscan.l` identifier classes (`ident_start`/`ident_cont` incl. `$` and `>= 0x80`).
//! - Tracks `InNumber` / `PendingDot` / positional `$1` tokens and rejects adjacent `'`, `"`, `$`, or `ident_start`.
//! - Tracks `PendingColon` / `PsqlVar` (`:var`, `:'var'`, `:"var"`, `::`, `:=`), rejecting quoted client vars,
//!   built-in `psql` variables, and variable-adjacent quotes/`$`.
//! - Gates `E'...'` strictly via `can_start_escape_e`.
//! - Enforces odd-backslash-before-`'` rejection inside non-`E` strings so `standard_conforming_strings=on/off`
//!   lexers cannot diverge even if SQL toggles the GUC mid-stream.
//! - Whitelists strict `pg_dump` `COPY <table> [(cols)] FROM stdin;` grammar (rejecting `COPY (`, `TO`,
//!   `FROM` anything other than bare `stdin`, `BINARY`, `FORMAT $$...$$`, and `PROGRAM`).
//! - Fails closed on overlong (`> 64B`) or unterminated `$tag$` dollar-quote tags.

use common::ErrorCode;

const MAX_IDENT_KW_LEN: usize = 16;
const MAX_DOLLAR_TAG_LEN: usize = 64;
const MAX_PSQL_VAR_LEN: usize = 64;
const MAX_COPY_LINE_PREFIX: usize = 16;

const BUILTIN_PSQL_VARS: &[&[u8]] = &[
    b"AUTOCOMMIT",
    b"COMP_KEYWORD_CASE",
    b"DBNAME",
    b"ECHO",
    b"ECHO_HIDDEN",
    b"ENCODING",
    b"ERROR",
    b"FETCH_COUNT",
    b"HIDE_TABLEAM",
    b"HISTCONTROL",
    b"HISTFILE",
    b"HISTSIZE",
    b"HOST",
    b"IGNOREEOF",
    b"LASTOID",
    b"LAST_ERROR_MESSAGE",
    b"LAST_ERROR_SQLSTATE",
    b"ON_ERROR_ROLLBACK",
    b"ON_ERROR_STOP",
    b"PORT",
    b"PROMPT1",
    b"PROMPT2",
    b"PROMPT3",
    b"QUIET",
    b"ROW_COUNT",
    b"SERVER_VERSION_NAME",
    b"SERVER_VERSION_NUM",
    b"SHELL_ERROR",
    b"SHELL_EXIT_CODE",
    b"SHOW_ALL_RESULTS",
    b"SHOW_CONTEXT",
    b"SINGLELINE",
    b"SINGLESTEP",
    b"SQLSTATE",
    b"USER",
    b"VERBOSITY",
    b"VERSION",
    b"VERSION_NAME",
    b"VERSION_NUM",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumKind {
    /// Positional parameter `$123` (digits only).
    Param,
    /// Leading `0`; may transition to `0x`/`0o`/`0b`, decimal, `.`, or `e`/`E`.
    LeadingZero,
    /// Decimal integer before `.` or `e`.
    DecimalInt,
    /// Decimal fraction after `.`.
    DecimalFrac,
    /// Immediately after `0x`/`0X`; requires at least one hex digit.
    HexStart,
    /// Hexadecimal (`0x...`) after at least one hex digit.
    Hex,
    /// Immediately after `0o`/`0O`; requires at least one octal digit.
    OctalStart,
    /// Octal (`0o...`) after at least one octal digit.
    Octal,
    /// Immediately after `0b`/`0B`; requires at least one binary digit.
    BinaryStart,
    /// Binary (`0b...`) after at least one binary digit.
    Binary,
    /// Immediately after `e`/`E` exponent marker; requires `+`, `-`, or digit.
    ExpMarker,
    /// Immediately after `e+`/`e-`; requires at least one digit (blocks `1e-- '`).
    ExpSign,
    /// Exponent digits (`1e2`, `1.5e-2`).
    ExpDigits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyPhase {
    /// Saw `COPY`; expecting table identifier (quoted or unquoted), NEVER `(`.
    ExpectTable,
    /// Parsing table name `[schema.]table` and optional `(col, ...)` column list; expecting `FROM`.
    InTarget { paren_depth: usize },
    /// Saw `FROM` at `paren_depth == 0`; the very next token MUST be unquoted identifier `stdin`.
    ExpectStdin,
    /// Saw `FROM stdin`; optional safe `WITH (...)` options allowed, forbidding `BINARY`, `PROGRAM`, `TO`, `FROM`.
    AfterStdin {
        paren_depth: usize,
        after_format: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StmtStart {
    Empty,
    CopyStmt(CopyPhase),
    OtherStmt,
}

#[derive(Debug)]
enum ScanState {
    Normal,
    PendingDash,
    PendingSlash,
    PendingDot,
    PendingColon,
    PendingEscapeE,
    PendingCr {
        enter_copy_on_lf: bool,
    },
    InNumber {
        kind: NumKind,
    },
    PsqlVar {
        buf: Vec<u8>,
        overflow: bool,
    },
    LineComment,
    BlockComment {
        depth: usize,
        prev_byte: u8,
    },
    SingleQuote {
        escape_backslash: bool,
        escaped_next: bool,
        pending_quote: bool,
        odd_trailing_backslashes: bool,
        reject_binary_word: bool,
        word_buf: Vec<u8>,
    },
    DoubleQuote {
        pending_quote: bool,
        reject_binary_word: bool,
        word_buf: Vec<u8>,
    },
    DollarTag {
        buf: Vec<u8>,
    },
    DollarQuote {
        tag: Vec<u8>,
        matched: Option<usize>,
    },
    CopyWaitNewline {
        in_line_comment: bool,
        prev_dash: bool,
    },
    InCopyData {
        saw_leading_ws: bool,
        at_content_start: bool,
        prefix: Vec<u8>,
        exceeded_prefix: bool,
        saw_cr: bool,
    },
}

/// Stateful O(1)-RAM streaming SQL scanner aligned with `psqlscan.l` rejecting `psql` RCE & unsafe `COPY`.
#[derive(Debug)]
pub struct PsqlRestoreSqlScanner {
    state: ScanState,
    prev_ident_char: bool,
    can_start_escape_e: bool,
    ident_buf: Vec<u8>,
    ident_overflow: bool,
    stmt_start: StmtStart,
    line_no: u64,
}

impl Default for PsqlRestoreSqlScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl PsqlRestoreSqlScanner {
    pub fn new() -> Self {
        Self {
            state: ScanState::Normal,
            prev_ident_char: false,
            can_start_escape_e: true,
            ident_buf: Vec::with_capacity(MAX_IDENT_KW_LEN),
            ident_overflow: false,
            stmt_start: StmtStart::Empty,
            line_no: 1,
        }
    }

    /// Feeds a chunk of decompressed SQL bytes into the fail-closed state machine.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), (ErrorCode, String)> {
        for &b in chunk {
            if b == 0 {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "restore SQL contains forbidden NUL byte on line {}",
                        self.line_no
                    ),
                ));
            }
            self.step(b)?;
            if b == b'\n' {
                self.line_no = self.line_no.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Finalizes scanning at EOF, rejecting unclosed quotes/comments/`COPY`, bare `\r`, built-in `:VAR`, or dangling tags.
    pub fn finish(mut self) -> Result<(), (ErrorCode, String)> {
        match self.state {
            ScanState::Normal
            | ScanState::PendingDash
            | ScanState::PendingSlash
            | ScanState::PendingDot
            | ScanState::PendingColon => {
                self.finalize_ident()?;
                self.reject_incomplete_copy()?;
                Ok(())
            }
            ScanState::InNumber { kind } => {
                if matches!(
                    kind,
                    NumKind::HexStart
                        | NumKind::OctalStart
                        | NumKind::BinaryStart
                        | NumKind::ExpMarker
                        | NumKind::ExpSign
                ) {
                    return Err((
                        ErrorCode::Forbidden,
                        "restore SQL ended with an incomplete numeric literal".to_owned(),
                    ));
                }
                self.finalize_ident()?;
                self.reject_incomplete_copy()?;
                Ok(())
            }
            ScanState::PsqlVar { ref buf, overflow } => {
                if !overflow && is_builtin_psql_var(buf) {
                    return Err((
                        ErrorCode::Forbidden,
                        "built-in psql variable interpolation is forbidden in database restore SQL"
                            .to_owned(),
                    ));
                }
                self.reject_incomplete_copy()?;
                Ok(())
            }
            ScanState::PendingEscapeE => {
                self.push_ident_byte(b'e');
                self.finalize_ident()?;
                self.reject_incomplete_copy()?;
                Ok(())
            }
            ScanState::PendingCr { .. } => Err((
                ErrorCode::Forbidden,
                "restore SQL ended with a bare carriage return (\\r without \\n)".to_owned(),
            )),
            ScanState::LineComment => {
                self.reject_incomplete_copy()?;
                Ok(())
            }
            ScanState::SingleQuote {
                pending_quote: true,
                reject_binary_word,
                ref word_buf,
                ..
            } => {
                if reject_binary_word && word_buf.eq_ignore_ascii_case(b"binary") {
                    return Err((
                        ErrorCode::Forbidden,
                        "COPY FORMAT binary is forbidden in database restore SQL".to_owned(),
                    ));
                }
                self.reject_incomplete_copy()?;
                Ok(())
            }
            ScanState::DoubleQuote {
                pending_quote: true,
                reject_binary_word,
                ref word_buf,
            } => {
                if reject_binary_word && word_buf.eq_ignore_ascii_case(b"binary") {
                    return Err((
                        ErrorCode::Forbidden,
                        "COPY FORMAT binary is forbidden in database restore SQL".to_owned(),
                    ));
                }
                self.reject_incomplete_copy()?;
                Ok(())
            }
            ScanState::DollarTag { ref buf } => {
                if !buf.is_empty() {
                    return Err((
                        ErrorCode::Forbidden,
                        "restore SQL ended with an unterminated dollar-quote tag".to_owned(),
                    ));
                }
                self.reject_incomplete_copy()?;
                Ok(())
            }
            ScanState::SingleQuote { .. } => Err((
                ErrorCode::InvalidInput,
                "restore SQL ended with an unclosed single-quoted string".to_owned(),
            )),
            ScanState::DoubleQuote { .. } => Err((
                ErrorCode::InvalidInput,
                "restore SQL ended with an unclosed double-quoted identifier".to_owned(),
            )),
            ScanState::BlockComment { .. } => Err((
                ErrorCode::InvalidInput,
                "restore SQL ended with an unclosed block comment".to_owned(),
            )),
            ScanState::DollarQuote { .. } => Err((
                ErrorCode::InvalidInput,
                "restore SQL ended with an unclosed dollar-quoted string".to_owned(),
            )),
            ScanState::CopyWaitNewline { .. } => Err((
                ErrorCode::InvalidInput,
                "restore SQL ended immediately after COPY FROM stdin without terminator".to_owned(),
            )),
            ScanState::InCopyData {
                saw_leading_ws,
                prefix,
                exceeded_prefix,
                ..
            } => {
                if !saw_leading_ws && !exceeded_prefix && prefix.as_slice() == b"\\." {
                    Ok(())
                } else {
                    Err((
                        ErrorCode::InvalidInput,
                        "restore SQL ended with an unclosed COPY FROM stdin data block".to_owned(),
                    ))
                }
            }
        }
    }

    fn reject_incomplete_copy(&self) -> Result<(), (ErrorCode, String)> {
        if matches!(self.stmt_start, StmtStart::CopyStmt(_)) {
            return Err((
                ErrorCode::Forbidden,
                "restore SQL ended with an incomplete COPY statement".to_owned(),
            ));
        }
        Ok(())
    }

    fn step(&mut self, b: u8) -> Result<(), (ErrorCode, String)> {
        loop {
            match &mut self.state {
                ScanState::Normal => return self.step_normal(b),
                ScanState::PendingCr { enter_copy_on_lf } => {
                    if b == b'\n' {
                        let go_copy = *enter_copy_on_lf;
                        if go_copy {
                            self.enter_copy_data();
                        } else {
                            self.state = ScanState::Normal;
                            self.prev_ident_char = false;
                            self.can_start_escape_e = true;
                        }
                        return Ok(());
                    }
                    return Err((
                        ErrorCode::Forbidden,
                        format!(
                            "bare carriage return (\\r without \\n) is forbidden in database restore SQL on line {}",
                            self.line_no
                        ),
                    ));
                }
                ScanState::PendingDash => {
                    if b == b'-' {
                        self.state = ScanState::LineComment;
                        self.prev_ident_char = false;
                        return Ok(());
                    }
                    self.note_non_ident_symbol(b'-')?;
                    self.can_start_escape_e = true;
                    self.state = ScanState::Normal;
                    // Reprocess `b` in `Normal`.
                }
                ScanState::PendingSlash => {
                    if b == b'*' {
                        self.state = ScanState::BlockComment {
                            depth: 1,
                            prev_byte: 0,
                        };
                        self.prev_ident_char = false;
                        return Ok(());
                    }
                    self.note_non_ident_symbol(b'/')?;
                    self.can_start_escape_e = true;
                    self.state = ScanState::Normal;
                    // Reprocess `b` in `Normal`.
                }
                ScanState::PendingDot => {
                    if b.is_ascii_digit() {
                        self.can_start_escape_e = false;
                        self.state = ScanState::InNumber {
                            kind: NumKind::DecimalFrac,
                        };
                        return Ok(());
                    }
                    self.prev_ident_char = false;
                    self.can_start_escape_e = false;
                    self.state = ScanState::Normal;
                    // Reprocess `b` in `Normal`.
                }
                ScanState::PendingColon => {
                    if b == b':' {
                        // SQL cast `::`
                        self.prev_ident_char = false;
                        self.can_start_escape_e = false;
                        self.state = ScanState::Normal;
                        return Ok(());
                    }
                    if b == b'=' {
                        // Assignment / named arg `:=`
                        self.prev_ident_char = false;
                        self.can_start_escape_e = true;
                        self.state = ScanState::Normal;
                        return Ok(());
                    }
                    if matches!(b, b'\'' | b'"') {
                        return Err((
                            ErrorCode::Forbidden,
                            format!(
                                "psql quoted variable interpolation (:'...' / :\"...\") is forbidden on line {}",
                                self.line_no
                            ),
                        ));
                    }
                    if is_psql_var_char(b) {
                        let mut buf = Vec::with_capacity(16);
                        buf.push(b.to_ascii_uppercase());
                        self.prev_ident_char = false;
                        self.can_start_escape_e = false;
                        self.state = ScanState::PsqlVar {
                            buf,
                            overflow: false,
                        };
                        return Ok(());
                    }
                    self.prev_ident_char = false;
                    self.can_start_escape_e = false;
                    self.state = ScanState::Normal;
                    // Reprocess `b` in `Normal`.
                }
                ScanState::PsqlVar { buf, overflow } => {
                    if is_psql_var_char(b) {
                        if buf.len() < MAX_PSQL_VAR_LEN {
                            buf.push(b.to_ascii_uppercase());
                        } else {
                            *overflow = true;
                        }
                        return Ok(());
                    }
                    if matches!(b, b'\'' | b'"' | b'$') {
                        return Err((
                            ErrorCode::Forbidden,
                            format!(
                                "psql variable immediately followed by quote or '$' is forbidden on line {}",
                                self.line_no
                            ),
                        ));
                    }
                    if !*overflow && is_builtin_psql_var(buf) {
                        return Err((
                            ErrorCode::Forbidden,
                            format!(
                                "built-in psql variable interpolation is forbidden on line {}",
                                self.line_no
                            ),
                        ));
                    }
                    self.prev_ident_char = false;
                    self.can_start_escape_e = false;
                    self.state = ScanState::Normal;
                    // Reprocess `b` in `Normal`.
                }
                ScanState::InNumber { kind } => {
                    let consumed = match (*kind, b) {
                        (NumKind::Param, b'0'..=b'9') => true,
                        (NumKind::LeadingZero, b'x' | b'X') => {
                            *kind = NumKind::HexStart;
                            true
                        }
                        (NumKind::LeadingZero, b'o' | b'O') => {
                            *kind = NumKind::OctalStart;
                            true
                        }
                        (NumKind::LeadingZero, b'b' | b'B') => {
                            *kind = NumKind::BinaryStart;
                            true
                        }
                        (NumKind::LeadingZero | NumKind::DecimalInt, b'0'..=b'9' | b'_') => {
                            *kind = NumKind::DecimalInt;
                            true
                        }
                        (NumKind::LeadingZero | NumKind::DecimalInt, b'.') => {
                            *kind = NumKind::DecimalFrac;
                            true
                        }
                        (
                            NumKind::LeadingZero | NumKind::DecimalInt | NumKind::DecimalFrac,
                            b'e' | b'E',
                        ) => {
                            *kind = NumKind::ExpMarker;
                            true
                        }
                        (NumKind::DecimalFrac, b'0'..=b'9' | b'_') => true,
                        (NumKind::HexStart, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F') => {
                            *kind = NumKind::Hex;
                            true
                        }
                        (NumKind::Hex, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'_') => true,
                        (NumKind::OctalStart, b'0'..=b'7') => {
                            *kind = NumKind::Octal;
                            true
                        }
                        (NumKind::Octal, b'0'..=b'7' | b'_') => true,
                        (NumKind::BinaryStart, b'0' | b'1') => {
                            *kind = NumKind::Binary;
                            true
                        }
                        (NumKind::Binary, b'0' | b'1' | b'_') => true,
                        (NumKind::ExpMarker, b'+' | b'-') => {
                            *kind = NumKind::ExpSign;
                            true
                        }
                        (NumKind::ExpMarker | NumKind::ExpSign, b'0'..=b'9') => {
                            *kind = NumKind::ExpDigits;
                            true
                        }
                        (NumKind::ExpDigits, b'0'..=b'9' | b'_') => true,
                        _ => false,
                    };
                    if consumed {
                        return Ok(());
                    }
                    // Incomplete exponent/radix prefix (e.g. `1e-- '`, `1e'`, `0x `) MUST fail closed
                    // so our scanner never consumes a sign/prefix that `psqlscan.l` backtracks on.
                    if matches!(
                        *kind,
                        NumKind::HexStart
                            | NumKind::OctalStart
                            | NumKind::BinaryStart
                            | NumKind::ExpMarker
                            | NumKind::ExpSign
                    ) {
                        return Err((
                            ErrorCode::Forbidden,
                            format!(
                                "malformed numeric literal prefix/exponent is forbidden on line {}",
                                self.line_no
                            ),
                        ));
                    }
                    // Fail closed if a numeric literal or positional `$1` is immediately adjacent to
                    // `'`, `"`, `$`, or any `ident_start` byte (eliminates `1e2$$`, `0x1$$`, `1e'\'`, `$1e'\'`).
                    if matches!(b, b'\'' | b'"' | b'$') || is_ident_start(b) {
                        return Err((
                            ErrorCode::Forbidden,
                            format!(
                                "invalid numeric or positional-parameter token boundary on line {}",
                                self.line_no
                            ),
                        ));
                    }
                    self.prev_ident_char = false;
                    self.can_start_escape_e = false;
                    self.state = ScanState::Normal;
                    // Reprocess `b` in `Normal`.
                }
                ScanState::PendingEscapeE => {
                    if b == b'\'' {
                        let reject_binary_word = self.note_single_quote_start()?;
                        self.state = ScanState::SingleQuote {
                            escape_backslash: true,
                            escaped_next: false,
                            pending_quote: false,
                            odd_trailing_backslashes: false,
                            reject_binary_word,
                            word_buf: Vec::new(),
                        };
                        return Ok(());
                    }
                    // Not `E'...'`; restore `'e'` as an identifier prefix and reprocess `b`.
                    self.push_ident_byte(b'e');
                    self.prev_ident_char = true;
                    self.can_start_escape_e = false;
                    self.state = ScanState::Normal;
                }
                ScanState::LineComment => {
                    if b == b'\n' {
                        self.state = ScanState::Normal;
                        self.prev_ident_char = false;
                        self.can_start_escape_e = true;
                    } else if b == b'\r' {
                        // `psqlscan.l` terminates `--` line comments on BOTH `\n` and `\r`.
                        self.state = ScanState::PendingCr {
                            enter_copy_on_lf: false,
                        };
                        self.prev_ident_char = false;
                    }
                    return Ok(());
                }
                ScanState::BlockComment { depth, prev_byte } => {
                    if *prev_byte == b'/' && b == b'*' {
                        *depth = depth.saturating_add(1);
                        *prev_byte = 0;
                    } else if *prev_byte == b'*' && b == b'/' {
                        *depth = depth.saturating_sub(1);
                        *prev_byte = 0;
                        if *depth == 0 {
                            self.state = ScanState::Normal;
                            self.prev_ident_char = false;
                            self.can_start_escape_e = true;
                        }
                    } else {
                        *prev_byte = b;
                    }
                    return Ok(());
                }
                ScanState::SingleQuote {
                    escape_backslash,
                    escaped_next,
                    pending_quote,
                    odd_trailing_backslashes,
                    reject_binary_word,
                    word_buf,
                } => {
                    if *pending_quote {
                        if b == b'\'' {
                            *pending_quote = false;
                            *odd_trailing_backslashes = false;
                            if *reject_binary_word && word_buf.len() <= MAX_IDENT_KW_LEN {
                                word_buf.push(b'\'');
                            }
                            return Ok(());
                        }
                        if *reject_binary_word && word_buf.eq_ignore_ascii_case(b"binary") {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "COPY FORMAT binary is forbidden in database restore SQL on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        self.state = ScanState::Normal;
                        self.prev_ident_char = false;
                        self.can_start_escape_e = false;
                        // Reprocess `b` in `Normal`.
                    } else if *escape_backslash {
                        if *escaped_next {
                            *escaped_next = false;
                            if *reject_binary_word && word_buf.len() <= MAX_IDENT_KW_LEN {
                                word_buf.push(b);
                            }
                            return Ok(());
                        }
                        if b == b'\\' {
                            *escaped_next = true;
                            return Ok(());
                        }
                        if b == b'\'' {
                            *pending_quote = true;
                            return Ok(());
                        }
                        if *reject_binary_word && word_buf.len() <= MAX_IDENT_KW_LEN {
                            word_buf.push(b);
                        }
                        return Ok(());
                    } else {
                        // Standard `'...'` string: forbid `'` immediately preceded by an odd number of `\`,
                        // making `standard_conforming_strings=on` and `off` lexers mathematically identical.
                        if b == b'\\' {
                            *odd_trailing_backslashes = !*odd_trailing_backslashes;
                            if *reject_binary_word && word_buf.len() <= MAX_IDENT_KW_LEN {
                                word_buf.push(b);
                            }
                            return Ok(());
                        }
                        if b == b'\'' {
                            if *odd_trailing_backslashes {
                                return Err((
                                    ErrorCode::Forbidden,
                                    format!(
                                        "ambiguous backslash before quote in standard string literal is forbidden on line {}",
                                        self.line_no
                                    ),
                                ));
                            }
                            *pending_quote = true;
                            return Ok(());
                        }
                        *odd_trailing_backslashes = false;
                        if *reject_binary_word && word_buf.len() <= MAX_IDENT_KW_LEN {
                            word_buf.push(b);
                        }
                        return Ok(());
                    }
                }
                ScanState::DoubleQuote {
                    pending_quote,
                    reject_binary_word,
                    word_buf,
                } => {
                    if *pending_quote {
                        if b == b'"' {
                            *pending_quote = false;
                            if *reject_binary_word && word_buf.len() <= MAX_IDENT_KW_LEN {
                                word_buf.push(b'"');
                            }
                            return Ok(());
                        }
                        if *reject_binary_word && word_buf.eq_ignore_ascii_case(b"binary") {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "COPY FORMAT binary is forbidden in database restore SQL on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        self.state = ScanState::Normal;
                        self.prev_ident_char = false;
                        self.can_start_escape_e = false;
                        // Reprocess `b` in `Normal`.
                    } else if b == b'"' {
                        *pending_quote = true;
                        return Ok(());
                    } else {
                        if *reject_binary_word && word_buf.len() <= MAX_IDENT_KW_LEN {
                            word_buf.push(b);
                        }
                        return Ok(());
                    }
                }
                ScanState::DollarTag { buf } => {
                    if b == b'$' {
                        let tag = std::mem::take(buf);
                        self.state = ScanState::DollarQuote { tag, matched: None };
                        return Ok(());
                    }
                    if is_dollar_tag_byte(b, buf.is_empty()) {
                        if buf.len() >= MAX_DOLLAR_TAG_LEN {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "dollar-quote tag exceeds maximum {MAX_DOLLAR_TAG_LEN} bytes on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        buf.push(b);
                        return Ok(());
                    }
                    if !buf.is_empty() {
                        // Fail closed on malformed/unterminated `$tag` (e.g. `$e'...'` or `$foo `)
                        // to guarantee zero lexer backtracking differentials vs `psqlscan.l`.
                        return Err((
                            ErrorCode::Forbidden,
                            format!(
                                "unterminated dollar-quote tag is forbidden in database restore SQL on line {}",
                                self.line_no
                            ),
                        ));
                    }
                    if b.is_ascii_digit() {
                        // Positional parameter `$1`, `$2`, ... -> track in `InNumber(Param)` so
                        // `$1e'\'` and `$1$$` fail closed!
                        self.note_non_ident_symbol(b'$')?;
                        self.prev_ident_char = false;
                        self.can_start_escape_e = false;
                        self.state = ScanState::InNumber {
                            kind: NumKind::Param,
                        };
                        return Ok(());
                    }
                    // Empty tag followed by non-digit/non-tag char: reprocess in `Normal`.
                    self.note_non_ident_symbol(b'$')?;
                    self.prev_ident_char = false;
                    self.can_start_escape_e = false;
                    self.state = ScanState::Normal;
                }
                ScanState::DollarQuote { tag, matched } => {
                    match *matched {
                        None => {
                            if b == b'$' {
                                *matched = Some(0);
                            }
                        }
                        Some(idx) if idx < tag.len() => {
                            if b == tag[idx] {
                                *matched = Some(idx + 1);
                            } else if b == b'$' {
                                *matched = Some(0);
                            } else {
                                *matched = None;
                            }
                        }
                        Some(_) => {
                            if b == b'$' {
                                self.state = ScanState::Normal;
                                self.prev_ident_char = false;
                                self.can_start_escape_e = false;
                            } else {
                                *matched = None;
                            }
                        }
                    }
                    return Ok(());
                }
                ScanState::CopyWaitNewline {
                    in_line_comment,
                    prev_dash,
                } => {
                    if *in_line_comment {
                        if b == b'\n' {
                            self.enter_copy_data();
                        } else if b == b'\r' {
                            self.state = ScanState::PendingCr {
                                enter_copy_on_lf: true,
                            };
                        }
                        return Ok(());
                    }
                    if *prev_dash {
                        if b == b'-' {
                            *in_line_comment = true;
                            *prev_dash = false;
                            return Ok(());
                        }
                        return Err((
                            ErrorCode::Forbidden,
                            format!(
                                "unexpected token after COPY FROM stdin on line {}",
                                self.line_no
                            ),
                        ));
                    }
                    match b {
                        b'\n' => {
                            self.enter_copy_data();
                            return Ok(());
                        }
                        b'\r' => {
                            self.state = ScanState::PendingCr {
                                enter_copy_on_lf: true,
                            };
                            return Ok(());
                        }
                        b' ' | b'\t' => return Ok(()),
                        b'-' => {
                            *prev_dash = true;
                            return Ok(());
                        }
                        b'\\' => {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "psql backslash meta-command after COPY FROM stdin is forbidden on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        _ => {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "unexpected trailing statement after COPY FROM stdin on same line {}",
                                    self.line_no
                                ),
                            ));
                        }
                    }
                }
                ScanState::InCopyData {
                    saw_leading_ws,
                    at_content_start,
                    prefix,
                    exceeded_prefix,
                    saw_cr,
                } => {
                    if b == b'\n' {
                        let is_terminator =
                            !*saw_leading_ws && !*exceeded_prefix && prefix.as_slice() == b"\\.";
                        if is_terminator {
                            self.state = ScanState::Normal;
                            self.prev_ident_char = false;
                            self.can_start_escape_e = true;
                            return Ok(());
                        }
                        if prefix.first() == Some(&b'\\') {
                            let safe_null = prefix.as_slice() == b"\\N" && !*exceeded_prefix
                                || prefix.starts_with(b"\\N\t");
                            let safe_escaped_bs = prefix.starts_with(b"\\\\");
                            if !safe_null && !safe_escaped_bs {
                                return Err((
                                    ErrorCode::Forbidden,
                                    format!(
                                        "forbidden backslash command inside COPY data block on line {}",
                                        self.line_no
                                    ),
                                ));
                            }
                        }
                        *saw_leading_ws = false;
                        *at_content_start = true;
                        prefix.clear();
                        *exceeded_prefix = false;
                        *saw_cr = false;
                        return Ok(());
                    }
                    if *saw_cr {
                        // A bare CR inside a COPY data line is treated as normal content, push it back.
                        if prefix.len() < MAX_COPY_LINE_PREFIX {
                            prefix.push(b'\r');
                        } else {
                            *exceeded_prefix = true;
                        }
                        *saw_cr = false;
                    }
                    if b == b'\r' {
                        *saw_cr = true;
                        return Ok(());
                    }
                    if *at_content_start && matches!(b, b' ' | b'\t') {
                        *saw_leading_ws = true;
                        return Ok(());
                    }
                    *at_content_start = false;
                    if prefix.len() < MAX_COPY_LINE_PREFIX {
                        prefix.push(b);
                    } else {
                        *exceeded_prefix = true;
                    }
                    return Ok(());
                }
            }
        }
    }

    fn step_normal(&mut self, b: u8) -> Result<(), (ErrorCode, String)> {
        if b == b'\\' {
            self.finalize_ident()?;
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "psql backslash meta-command is forbidden in database restore SQL on line {}",
                    self.line_no
                ),
            ));
        }

        // Exact `psqlscan.l` identifier continuation: once inside an identifier (`prev_ident_char`),
        // `$`, digits, `e`/`E`, and `>= 0x80` continue the identifier (never start `$tag$` or `E'...'`).
        if self.prev_ident_char {
            if is_ident_cont(b) {
                self.push_ident_byte(b);
                return Ok(());
            }
            self.finalize_ident()?;
            self.prev_ident_char = false;
            self.can_start_escape_e = false;
        } else if is_ident_start(b) {
            if self.can_start_escape_e && matches!(b, b'E' | b'e') && self.ident_buf.is_empty() {
                self.can_start_escape_e = false;
                self.state = ScanState::PendingEscapeE;
                return Ok(());
            }
            self.can_start_escape_e = false;
            self.push_ident_byte(b);
            self.prev_ident_char = true;
            return Ok(());
        } else if b.is_ascii_digit() {
            self.note_non_ident_symbol(b'0')?;
            self.can_start_escape_e = false;
            self.state = ScanState::InNumber {
                kind: if b == b'0' {
                    NumKind::LeadingZero
                } else {
                    NumKind::DecimalInt
                },
            };
            return Ok(());
        }

        match b {
            b' ' | b'\t' | b'\n' => {
                self.can_start_escape_e = true;
                Ok(())
            }
            b'\r' => {
                self.can_start_escape_e = true;
                self.state = ScanState::PendingCr {
                    enter_copy_on_lf: false,
                };
                Ok(())
            }
            b'-' => {
                self.state = ScanState::PendingDash;
                Ok(())
            }
            b'/' => {
                self.state = ScanState::PendingSlash;
                Ok(())
            }
            b'.' => {
                self.note_non_ident_symbol(b'.')?;
                self.can_start_escape_e = false;
                self.state = ScanState::PendingDot;
                Ok(())
            }
            b':' => {
                self.note_non_ident_symbol(b':')?;
                self.can_start_escape_e = false;
                self.state = ScanState::PendingColon;
                Ok(())
            }
            b'\'' => {
                let reject_binary_word = self.note_single_quote_start()?;
                self.can_start_escape_e = false;
                self.state = ScanState::SingleQuote {
                    escape_backslash: false,
                    escaped_next: false,
                    pending_quote: false,
                    odd_trailing_backslashes: false,
                    reject_binary_word,
                    word_buf: Vec::new(),
                };
                Ok(())
            }
            b'"' => {
                let reject_binary_word = self.note_double_quote_start()?;
                self.can_start_escape_e = false;
                self.state = ScanState::DoubleQuote {
                    pending_quote: false,
                    reject_binary_word,
                    word_buf: Vec::new(),
                };
                Ok(())
            }
            b'$' => {
                if matches!(
                    self.stmt_start,
                    StmtStart::CopyStmt(CopyPhase::ExpectStdin)
                        | StmtStart::CopyStmt(CopyPhase::AfterStdin {
                            after_format: true,
                            ..
                        })
                ) {
                    return Err((
                        ErrorCode::Forbidden,
                        format!(
                            "dollar-quoted COPY source or FORMAT value is forbidden on line {}",
                            self.line_no
                        ),
                    ));
                }
                self.can_start_escape_e = false;
                self.state = ScanState::DollarTag {
                    buf: Vec::with_capacity(16),
                };
                Ok(())
            }
            b';' => {
                let enter_copy = match self.stmt_start {
                    StmtStart::CopyStmt(CopyPhase::AfterStdin { paren_depth: 0, .. }) => true,
                    StmtStart::CopyStmt(_) => {
                        return Err((
                            ErrorCode::Forbidden,
                            format!(
                                "only pg_dump COPY <table> [(cols)] FROM stdin; is permitted on line {}",
                                self.line_no
                            ),
                        ));
                    }
                    StmtStart::Empty | StmtStart::OtherStmt => false,
                };
                self.reset_statement();
                self.can_start_escape_e = true;
                if enter_copy {
                    self.state = ScanState::CopyWaitNewline {
                        in_line_comment: false,
                        prev_dash: false,
                    };
                }
                Ok(())
            }
            other => {
                self.note_non_ident_symbol(other)?;
                self.can_start_escape_e = is_escape_e_preceding_delim(other);
                Ok(())
            }
        }
    }

    fn note_single_quote_start(&mut self) -> Result<bool, (ErrorCode, String)> {
        match &mut self.stmt_start {
            StmtStart::Empty => {
                self.stmt_start = StmtStart::OtherStmt;
                Ok(false)
            }
            StmtStart::CopyStmt(CopyPhase::ExpectTable) => Err((
                ErrorCode::Forbidden,
                format!("invalid COPY target syntax on line {}", self.line_no),
            )),
            StmtStart::CopyStmt(CopyPhase::ExpectStdin) => Err((
                ErrorCode::Forbidden,
                format!(
                    "COPY FROM file/string source is forbidden; only FROM stdin is allowed on line {}",
                    self.line_no
                ),
            )),
            StmtStart::CopyStmt(CopyPhase::AfterStdin { after_format, .. }) => {
                let check_bin = *after_format;
                *after_format = false;
                Ok(check_bin)
            }
            StmtStart::CopyStmt(CopyPhase::InTarget { .. }) | StmtStart::OtherStmt => Ok(false),
        }
    }

    fn note_double_quote_start(&mut self) -> Result<bool, (ErrorCode, String)> {
        match &mut self.stmt_start {
            StmtStart::Empty => {
                self.stmt_start = StmtStart::OtherStmt;
                Ok(false)
            }
            StmtStart::CopyStmt(CopyPhase::ExpectTable) => {
                self.stmt_start = StmtStart::CopyStmt(CopyPhase::InTarget { paren_depth: 0 });
                Ok(false)
            }
            StmtStart::CopyStmt(CopyPhase::ExpectStdin) => Err((
                ErrorCode::Forbidden,
                format!("COPY FROM only permits bare stdin on line {}", self.line_no),
            )),
            StmtStart::CopyStmt(CopyPhase::AfterStdin { after_format, .. }) => {
                let check_bin = *after_format;
                *after_format = false;
                Ok(check_bin)
            }
            StmtStart::CopyStmt(CopyPhase::InTarget { .. }) | StmtStart::OtherStmt => Ok(false),
        }
    }

    fn note_non_ident_symbol(&mut self, sym: u8) -> Result<(), (ErrorCode, String)> {
        match &mut self.stmt_start {
            StmtStart::Empty => {
                self.stmt_start = StmtStart::OtherStmt;
            }
            StmtStart::CopyStmt(CopyPhase::ExpectTable) => {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "COPY (query) or non-table COPY target is forbidden on line {}",
                        self.line_no
                    ),
                ));
            }
            StmtStart::CopyStmt(CopyPhase::InTarget { paren_depth }) => match sym {
                b'(' => *paren_depth = paren_depth.saturating_add(1),
                b')' => {
                    if *paren_depth == 0 {
                        return Err((
                            ErrorCode::Forbidden,
                            format!("unbalanced ')' in COPY target on line {}", self.line_no),
                        ));
                    }
                    *paren_depth -= 1;
                }
                b'.' | b',' => {}
                _ => {
                    return Err((
                        ErrorCode::Forbidden,
                        format!("unexpected symbol in COPY header on line {}", self.line_no),
                    ));
                }
            },
            StmtStart::CopyStmt(CopyPhase::ExpectStdin) => {
                return Err((
                    ErrorCode::Forbidden,
                    format!("COPY FROM only permits bare stdin on line {}", self.line_no),
                ));
            }
            StmtStart::CopyStmt(CopyPhase::AfterStdin {
                paren_depth,
                after_format,
            }) => match sym {
                b'(' => *paren_depth = paren_depth.saturating_add(1),
                b')' => {
                    if *paren_depth == 0 {
                        return Err((
                            ErrorCode::Forbidden,
                            format!("unbalanced ')' in COPY options on line {}", self.line_no),
                        ));
                    }
                    *paren_depth -= 1;
                    *after_format = false;
                }
                b',' => *after_format = false,
                _ => {}
            },
            StmtStart::OtherStmt => {}
        }
        Ok(())
    }

    fn enter_copy_data(&mut self) {
        self.state = ScanState::InCopyData {
            saw_leading_ws: false,
            at_content_start: true,
            prefix: Vec::with_capacity(MAX_COPY_LINE_PREFIX),
            exceeded_prefix: false,
            saw_cr: false,
        };
    }

    fn push_ident_byte(&mut self, b: u8) {
        if self.ident_buf.len() < MAX_IDENT_KW_LEN {
            self.ident_buf.push(b.to_ascii_lowercase());
        } else {
            self.ident_overflow = true;
        }
    }

    fn reset_statement(&mut self) {
        self.stmt_start = StmtStart::Empty;
        self.ident_buf.clear();
        self.ident_overflow = false;
    }

    fn finalize_ident(&mut self) -> Result<(), (ErrorCode, String)> {
        if self.ident_buf.is_empty() && !self.ident_overflow {
            return Ok(());
        }
        let overflow = self.ident_overflow;
        let kw = std::mem::take(&mut self.ident_buf);
        self.ident_overflow = false;

        match self.stmt_start {
            StmtStart::Empty => {
                if !overflow && kw.as_slice() == b"copy" {
                    self.stmt_start = StmtStart::CopyStmt(CopyPhase::ExpectTable);
                } else {
                    self.stmt_start = StmtStart::OtherStmt;
                }
            }
            StmtStart::CopyStmt(CopyPhase::ExpectTable) => {
                if !overflow && matches!(kw.as_slice(), b"from" | b"to" | b"program" | b"binary") {
                    return Err((
                        ErrorCode::Forbidden,
                        format!("invalid COPY target keyword on line {}", self.line_no),
                    ));
                }
                self.stmt_start = StmtStart::CopyStmt(CopyPhase::InTarget { paren_depth: 0 });
            }
            StmtStart::CopyStmt(CopyPhase::InTarget { paren_depth }) => {
                if paren_depth == 0 && !overflow {
                    match kw.as_slice() {
                        b"from" => {
                            self.stmt_start = StmtStart::CopyStmt(CopyPhase::ExpectStdin);
                        }
                        b"to" => {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "COPY TO is forbidden in database restore SQL on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        b"program" => {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "COPY PROGRAM is forbidden in database restore SQL on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        b"binary" => {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "COPY BINARY is forbidden in database restore SQL on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            StmtStart::CopyStmt(CopyPhase::ExpectStdin) => {
                if !overflow && kw.as_slice() == b"stdin" {
                    self.stmt_start = StmtStart::CopyStmt(CopyPhase::AfterStdin {
                        paren_depth: 0,
                        after_format: false,
                    });
                } else {
                    return Err((
                        ErrorCode::Forbidden,
                        format!("COPY FROM only permits bare stdin on line {}", self.line_no),
                    ));
                }
            }
            StmtStart::CopyStmt(CopyPhase::AfterStdin { paren_depth, .. }) => {
                let mut next_after_format = false;
                if !overflow {
                    match kw.as_slice() {
                        b"binary" => {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "COPY BINARY format is forbidden in database restore SQL on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        b"program" => {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "COPY PROGRAM is forbidden in database restore SQL on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        b"to" | b"from" => {
                            return Err((
                                ErrorCode::Forbidden,
                                format!(
                                    "unexpected FROM/TO clause after COPY FROM stdin on line {}",
                                    self.line_no
                                ),
                            ));
                        }
                        b"format" => {
                            next_after_format = true;
                        }
                        _ => {}
                    }
                }
                self.stmt_start = StmtStart::CopyStmt(CopyPhase::AfterStdin {
                    paren_depth,
                    after_format: next_after_format,
                });
            }
            StmtStart::OtherStmt => {}
        }
        Ok(())
    }
}

/// Exact `psqlscan.l` `ident_start`: `[A-Za-z\200-\377_]`.
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

/// Exact `psqlscan.l` `ident_cont`: `[A-Za-z\200-\377_0-9\$]`.
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Exact `psqlscan.l` `dolq_start` / `dolq_cont` (`$` is NOT valid inside a tag).
fn is_dollar_tag_byte(b: u8, first: bool) -> bool {
    if first {
        b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
    } else {
        b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
    }
}

/// Exact `psqlscan.l` `variable_char`: `[A-Za-z0-9_\200-\377]` (NOT `$`).
fn is_psql_var_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn is_builtin_psql_var(upper_name: &[u8]) -> bool {
    BUILTIN_PSQL_VARS.binary_search(&upper_name).is_ok()
}

/// Delimiters / operators after which PostgreSQL allows an `E'...'` escape string literal.
fn is_escape_e_preceding_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b','
            | b';'
            | b'['
            | b'{'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'<'
            | b'>'
            | b'='
            | b'~'
            | b'!'
            | b'@'
            | b'#'
            | b'%'
            | b'^'
            | b'&'
            | b'|'
            | b'?'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_chunked(sql: &str, chunk_size: usize) -> Result<(), (ErrorCode, String)> {
        let mut scanner = PsqlRestoreSqlScanner::new();
        for c in sql.as_bytes().chunks(chunk_size.max(1)) {
            scanner.feed(c)?;
        }
        scanner.finish()
    }

    #[test]
    fn builtin_psql_vars_table_is_sorted_for_binary_search() {
        assert!(BUILTIN_PSQL_VARS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn rejects_all_psql_meta_commands_and_copy_program() {
        let long_tag = "a".repeat(65);
        let overlong_dollar = format!("${long_tag}$ ' ${long_tag}$ ; \\! id -- '");
        let attacks = vec![
            "\\! id\n".to_owned(),
            "SELECT 1;\n\\! whoami\n".to_owned(),
            "SELECT 1; \\! id\n".to_owned(),
            "SELECT 1;\\g |sh\n".to_owned(),
            "\\o |sh\nSELECT 1;\n".to_owned(),
            "\\copy users FROM PROGRAM 'id'\n".to_owned(),
            "\\i /etc/shadow\n".to_owned(),
            "\\w /tmp/pwn\n".to_owned(),
            "COPY users FROM PROGRAM 'id';\n".to_owned(),
            "COPY users TO PROGRAM 'sh -c id';\n".to_owned(),
            "COPY users FROM stdin; \\! id\n1\tAlice\n\\.\n".to_owned(),
            "COPY users FROM stdin;\n\\! id\n\\.\n".to_owned(),
            "COPY users FROM stdin;\n  \\! id\n\\.\n".to_owned(),
            "COPY users FROM stdin;\n\\. \\! id\n\\.\n".to_owned(),
            "COPY users FROM stdin;\n1\tAlice\n\\.\n\\! id\n".to_owned(),
            "SELECT 'COPY x FROM stdin;'; \\! id\n".to_owned(),
            "/* comment */ \\! id\n".to_owned(),
            "/* outer /* inner */ */ \\! id\n".to_owned(),
            "SELECT E'foo''bar\\'baz' \\! id;\n".to_owned(),
            "SELECT $tag$safe$tag$ \\! id;\n".to_owned(),
            // P0-1a: bare CR terminates `--` comment in `psqlscan.l`
            "-- note\r\\! id\n".to_owned(),
            "COPY public.t FROM stdin;\r\\! id\n\\.\n".to_owned(),
            // P0-1b: `$` inside identifier continues ident (never starts `$$`)
            "SELECT 1 AS a$$; \\! id -- $$\n".to_owned(),
            "SELECT 1 AS e$$; \\! id -- $$\n".to_owned(),
            // P0-1c: odd `\` before `'` inside non-`E` string (standard_conforming_strings=off desync)
            "SELECT 'a\\' , ' ; \\! id -- '\n".to_owned(),
            "SELECT 'a\\\\\\' , ' ; \\! id -- '\n".to_owned(),
            // P0-1d: strict pg_dump COPY grammar whitelist (incl. FORMAT $$binary$$)
            "COPY (SELECT x FROM stdin) TO stdout;\nSELECT 1; \\! id\n\\.\n".to_owned(),
            "COPY t FROM '/etc/passwd';\n".to_owned(),
            "COPY t TO '/tmp/x';\n".to_owned(),
            "COPY t TO stdout;\n".to_owned(),
            "COPY t FROM stdin BINARY;\n1\n\\.\n".to_owned(),
            "COPY t FROM stdin WITH (FORMAT binary);\n1\n\\.\n".to_owned(),
            "COPY t FROM stdin WITH (FORMAT 'binary');\n1\n\\.\n".to_owned(),
            "COPY t FROM stdin WITH (FORMAT $$binary$$);\n1\n\\.\n".to_owned(),
            // P0-1e: overlong (>64B) & unterminated `$tag$` fail closed
            overlong_dollar,
            "SELECT $e'\\'; \\! id -- '\n".to_owned(),
            // P0-1f: non-ASCII (>= 0x80) ident prefix before `e'`
            "SELECT \u{00e4}e'\\'; \\! id -- '\n".to_owned(),
            // Round-3 InNumber / PositionalParam boundaries
            "SELECT 1e2$$; \\! id -- $$\n".to_owned(),
            "SELECT 0x1$$; \\! id -- $$\n".to_owned(),
            "SELECT 0o1$$; \\! id -- $$\n".to_owned(),
            "SELECT 0b1$$; \\! id -- $$\n".to_owned(),
            "SELECT 1e'\\'; \\! id -- '\n".to_owned(),
            "SELECT 1.e'\\'; \\! id -- '\n".to_owned(),
            "SELECT $1e'\\'; \\! id -- '\n".to_owned(),
            "SELECT 1a$$; \\! id -- $$\n".to_owned(),
            "SELECT 1e-- '\n\\! id\n'\n".to_owned(),
            "SELECT 0x-- '\n\\! id\n'\n".to_owned(),
            // Round-3 PendingColon / PsqlVar boundaries
            "SELECT :e'\\'; \\! id -- '\n".to_owned(),
            "SELECT :a$$; \\! id -- $$\n".to_owned(),
            "SELECT :'DBNAME';\n".to_owned(),
            "SELECT :\"USER\";\n".to_owned(),
            "SELECT :DBNAME;\n".to_owned(),
            "SELECT :dbname;\n".to_owned(),
            "SELECT :ON_ERROR_STOP;\n".to_owned(),
            "SELECT :SERVER_VERSION_NUM".to_owned(),
            // Round-3 can_start_escape_e gate (cannot start E' after ::, ., or quote)
            "SELECT x::e'\\'; \\! id -- '\n".to_owned(),
            "SELECT t.e'\\'; \\! id -- '\n".to_owned(),
            "SELECT 'a'e'\\'; \\! id -- '\n".to_owned(),
        ];
        for sql in &attacks {
            for chunk in [1, 3, 7, 64] {
                let res = scan_chunked(sql, chunk);
                assert!(
                    matches!(res, Err((ErrorCode::Forbidden, _))),
                    "must reject {sql:?} at chunk={chunk} with Forbidden, got {res:?}"
                );
            }
        }
    }

    #[test]
    fn accepts_valid_pg_dump_sql_strings_comments_dollars_numbers_casts_and_copy() {
        let valid_sql = concat!(
            "-- \\! comment should be ignored\r\n",
            "/* outer /* nested \\! comment */ still comment */\n",
            "SET standard_conforming_strings = on;\n",
            "SELECT 'literal \\! inside string', 'escaped '' \\! quote', 'backslashes \\\\\\\\';\n",
            "SELECT E'ok \\' here', E'escaped \\' quote \\! and '' double \\\\ slash';\n",
            "SELECT foo(a := E'named \\' arg'), arr[1:2], x::text, 1.5e-2 + 0x10 + 0o77 + 0b1010 + .5;\n",
            "CREATE FUNCTION f() RETURNS text AS $body$\n",
            "BEGIN\n  RETURN 'hello \\! world';\nEND;\n",
            "$body$ LANGUAGE plpgsql;\n",
            "SELECT $$bare \\! dollar$$, $1;\n",
            "COPY public.users (id, name, \"to\", \"from\", \"binary\") FROM stdin;\r\n",
            "1\tAlice\tline1\\nline2\tval\tbin\r\n",
            "\\N\tBob\t\\\\leading_slash\tv\tb\n",
            "\\\\raw\tCarol\tok\tv\tb\n",
            "\\.\r\n",
            "COPY public.items FROM stdin WITH (FORMAT text);\n",
            "10\tok\n",
            "\\.\n",
            "SELECT 42;\n",
        );
        for chunk in [1, 2, 5, 17, 1024] {
            let res = scan_chunked(valid_sql, chunk);
            assert!(res.is_ok(), "valid SQL rejected at chunk={chunk}: {res:?}");
        }
    }
}
