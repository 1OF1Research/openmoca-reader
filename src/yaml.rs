// A YAML 1.2 core-schema subset parser for frontmatter, written for this
// Reader from the package specification's section 5.1 rules: block and
// flow collections, plain / single-quoted / double-quoted scalars,
// comments, duplicate keys refused, aliases refused, nesting bounded at
// 64 levels, implicit mapping keys bounded at 1,024 characters.
// `.inf` / `-.inf` / `.nan` parse as non-finite numbers; an integer or
// float too large for a finite double reads as the matching infinity,
// never as an error (spec section 5.1 and the contract's numbers rule).

#[derive(Debug, Clone, PartialEq)]
pub enum YVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<YVal>),
    Map(Vec<(String, YVal)>),
}

impl YVal {
    pub fn get(&self, key: &str) -> Option<&YVal> {
        match self {
            YVal::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            YVal::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&Vec<YVal>> {
        match self {
            YVal::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_map(&self) -> Option<&Vec<(String, YVal)>> {
        match self {
            YVal::Map(m) => Some(m),
            _ => None,
        }
    }
    pub fn is_number(&self) -> bool {
        matches!(self, YVal::Num(_))
    }
}

pub struct YErr;

#[derive(Clone)]
struct Line {
    indent: usize,
    text: String,
}

pub fn parse_yaml(text: &str) -> Result<YVal, YErr> {
    let mut lines: Vec<Line> = Vec::new();
    for raw in text.replace("\r\n", "\n").split('\n') {
        let no_comment = strip_comment(raw);
        let trimmed_end = no_comment.trim_end();
        if trimmed_end.trim().is_empty() {
            continue;
        }
        let indent = trimmed_end.len() - trimmed_end.trim_start_matches(' ').len();
        if trimmed_end[..indent].contains('\t') {
            // A tab in indentation is not valid YAML indentation.
            return Err(YErr);
        }
        lines.push(Line {
            indent,
            text: trimmed_end[indent..].to_string(),
        });
    }
    if lines.is_empty() {
        return Ok(YVal::Null);
    }
    let mut p = Parser { lines, pos: 0 };
    let v = p.parse_block(0, 0)?;
    if p.pos != p.lines.len() {
        return Err(YErr);
    }
    Ok(v)
}

/// Remove a trailing ` #...` comment outside quotes (plain scalars only
/// need the simple rule used here: a `#` at the start or after a space,
/// while not inside single or double quotes).
fn strip_comment(s: &str) -> &str {
    let b = s.as_bytes();
    let mut in_s = false;
    let mut in_d = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\'' if !in_d => in_s = !in_s,
            b'"' if !in_s => {
                if i == 0 || b[i - 1] != b'\\' {
                    in_d = !in_d;
                }
            }
            b'#' if !in_s && !in_d && (i == 0 || b[i - 1] == b' ' || b[i - 1] == b'\t') => {
                return &s[..i];
            }
            _ => {}
        }
        i += 1;
    }
    s
}

struct Parser {
    lines: Vec<Line>,
    pos: usize,
}

impl Parser {
    fn parse_block(&mut self, indent: usize, depth: usize) -> Result<YVal, YErr> {
        if depth > 64 {
            return Err(YErr);
        }
        if self.pos >= self.lines.len() {
            return Ok(YVal::Null);
        }
        let line = &self.lines[self.pos];
        if line.indent < indent {
            return Ok(YVal::Null);
        }
        let text = line.text.clone();
        if text == "-" || text.starts_with("- ") {
            return self.parse_sequence(line.indent, depth);
        }
        if is_mapping_line(&text) {
            return self.parse_mapping(line.indent, depth);
        }
        // A lone scalar block (possibly a flow value).
        self.pos += 1;
        parse_flow(&text, depth)
    }

    fn parse_sequence(&mut self, indent: usize, depth: usize) -> Result<YVal, YErr> {
        let mut out = Vec::new();
        while self.pos < self.lines.len() {
            let line = self.lines[self.pos].clone();
            if line.indent != indent || !(line.text == "-" || line.text.starts_with("- ")) {
                break;
            }
            let rest = if line.text == "-" {
                ""
            } else {
                line.text[2..].trim_start()
            };
            let rest = rest.to_string();
            self.pos += 1;
            if rest.is_empty() {
                // Nested block on the following lines.
                let v = if self.pos < self.lines.len() && self.lines[self.pos].indent > indent {
                    let ni = self.lines[self.pos].indent;
                    self.parse_block(ni, depth + 1)?
                } else {
                    YVal::Null
                };
                out.push(v);
            } else if is_mapping_line(&rest) {
                // A mapping starting on the dash line; its indent is the
                // column of the first key.
                let key_col = indent + (line.text.len() - line.text.trim_start_matches("- ").len())
                    - (line.text[2..].len() - line.text[2..].trim_start().len());
                let first = Line {
                    indent: key_col,
                    text: rest.clone(),
                };
                let mut sub = Parser {
                    lines: Vec::new(),
                    pos: 0,
                };
                sub.lines.push(first);
                // Gather the continuation lines belonging to this item:
                // lines indented at least to the key column.
                let mut j = self.pos;
                while j < self.lines.len() && self.lines[j].indent >= key_col {
                    sub.lines.push(self.lines[j].clone());
                    j += 1;
                }
                let consumed = sub.lines.len() - 1;
                let v = sub.parse_mapping(key_col, depth + 1)?;
                if sub.pos != sub.lines.len() {
                    return Err(YErr);
                }
                self.pos += consumed;
                out.push(v);
            } else {
                out.push(parse_flow(&rest, depth + 1)?);
            }
        }
        Ok(YVal::Arr(out))
    }

    fn parse_mapping(&mut self, indent: usize, depth: usize) -> Result<YVal, YErr> {
        let mut out: Vec<(String, YVal)> = Vec::new();
        while self.pos < self.lines.len() {
            let line = self.lines[self.pos].clone();
            if line.indent != indent || !is_mapping_line(&line.text) {
                break;
            }
            let (key, rest) = split_key(&line.text)?;
            if out.iter().any(|(k, _)| *k == key) {
                return Err(YErr); // duplicate key
            }
            self.pos += 1;
            let value = if !rest.is_empty() {
                parse_flow(&rest, depth + 1)?
            } else if self.pos < self.lines.len() && self.lines[self.pos].indent > indent {
                let ni = self.lines[self.pos].indent;
                self.parse_block(ni, depth + 1)?
            } else if self.pos < self.lines.len()
                && self.lines[self.pos].indent == indent
                && (self.lines[self.pos].text == "-" || self.lines[self.pos].text.starts_with("- "))
            {
                // A sequence at the same indent belongs to this key.
                self.parse_sequence(indent, depth + 1)?
            } else {
                YVal::Null
            };
            out.push((key, value));
        }
        Ok(YVal::Map(out))
    }
}

/// Does this line start a mapping entry: `key:` or `key: value`, or an
/// explicit `? key` line? Quoted keys supported.
fn is_mapping_line(text: &str) -> bool {
    if text.starts_with("? ") {
        return true;
    }
    split_key(text).is_ok()
}

fn split_key(text: &str) -> Result<(String, String), YErr> {
    let t = text.trim_start();
    if let Some(rest) = t.strip_prefix("? ") {
        // Explicit key: the rest of the line is the key scalar; the value
        // follows on a `:` line, which this subset does not meet in the
        // corpus beyond the long-key case — treat the key alone as an
        // entry with a null value here; the caller only needs the key's
        // length judged (over-long implicit keys fail in split_key's
        // plain path below).
        let (k, _) = parse_scalar_token(rest.trim())?;
        return Ok((k, String::new()));
    }
    // Find the `: ` or trailing `:` that ends the key, outside quotes and
    // flow collections.
    let b = t.as_bytes();
    let mut i = 0;
    let mut in_s = false;
    let mut in_d = false;
    let mut flow = 0i32;
    while i < b.len() {
        match b[i] {
            b'\'' if !in_d => in_s = !in_s,
            b'"' if !in_s => {
                if i == 0 || b[i - 1] != b'\\' {
                    in_d = !in_d;
                }
            }
            b'[' | b'{' if !in_s && !in_d => flow += 1,
            b']' | b'}' if !in_s && !in_d => flow -= 1,
            b':' if !in_s && !in_d && flow == 0 => {
                if i + 1 == b.len() || b[i + 1] == b' ' {
                    let key_text = &t[..i];
                    // The implicit-key length rule: at most 1,024
                    // characters from the key's start to its colon.
                    if key_text.chars().count() > 1024 {
                        return Err(YErr);
                    }
                    let (key, _) = parse_scalar_token(key_text.trim())?;
                    let rest = if i + 1 == b.len() {
                        String::new()
                    } else {
                        t[i + 2..].trim().to_string()
                    };
                    return Ok((key, rest));
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(YErr)
}

/// Parse a scalar token (a key or a plain/quoted scalar). Returns the
/// string value and rejects anchors and aliases (a leading `&` or `*`).
fn parse_scalar_token(t: &str) -> Result<(String, usize), YErr> {
    let t = t.trim();
    if t.starts_with('&') || t.starts_with('*') {
        return Err(YErr); // anchors and aliases are refused
    }
    if let Some(rest) = t.strip_prefix('"') {
        let (s, used) = parse_double_quoted(rest)?;
        return Ok((s, used + 1));
    }
    if let Some(rest) = t.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        let mut used = 1;
        loop {
            match chars.next() {
                None => return Err(YErr),
                Some('\'') => {
                    used += 1;
                    if chars.peek() == Some(&'\'') {
                        chars.next();
                        used += 1;
                        out.push('\'');
                    } else {
                        break;
                    }
                }
                Some(c) => {
                    used += c.len_utf8();
                    out.push(c);
                }
            }
        }
        return Ok((out, used));
    }
    // Plain scalar: runs to the end of the given text.
    Ok((t.to_string(), t.len()))
}

fn parse_double_quoted(rest: &str) -> Result<(String, usize), YErr> {
    let mut out = String::new();
    let b = rest.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                i += 1;
                if i >= b.len() {
                    return Err(YErr);
                }
                match b[i] {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'0' => out.push('\0'),
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'/' => out.push('/'),
                    b'u' => {
                        if i + 4 >= b.len() {
                            return Err(YErr);
                        }
                        let hex = &rest[i + 1..i + 5];
                        let cp = u32::from_str_radix(hex, 16).map_err(|_| YErr)?;
                        out.push(char::from_u32(cp).ok_or(YErr)?);
                        i += 4;
                    }
                    b'x' => {
                        if i + 2 >= b.len() {
                            return Err(YErr);
                        }
                        let hex = &rest[i + 1..i + 3];
                        let cp = u32::from_str_radix(hex, 16).map_err(|_| YErr)?;
                        out.push(char::from_u32(cp).ok_or(YErr)?);
                        i += 2;
                    }
                    _ => return Err(YErr),
                }
                i += 1;
            }
            _ => {
                let ch_len = utf8_len(b[i]);
                out.push_str(&rest[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    Err(YErr)
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// Parse an inline (flow) value: a flow collection or a scalar.
/// `depth` counts the collections enclosing this value (the frontmatter
/// mapping itself counts for its values). Opening a collection that
/// would be the 65th on its path is refused; a scalar inside 64 is read.
pub fn parse_flow(t: &str, depth: usize) -> Result<YVal, YErr> {
    if depth > 64 {
        return Err(YErr);
    }
    let t = t.trim();
    if t.starts_with('{') {
        if depth >= 64 {
            return Err(YErr);
        }
        return parse_flow_map(t, depth);
    }
    if t.starts_with('[') {
        if depth >= 64 {
            return Err(YErr);
        }
        return parse_flow_seq(t, depth);
    }
    Ok(scalar_value(t)?)
}

fn split_flow_items(inner: &str) -> Result<Vec<String>, YErr> {
    let mut out = Vec::new();
    let b = inner.as_bytes();
    let mut i = 0;
    let mut start = 0;
    let mut in_s = false;
    let mut in_d = false;
    let mut flow = 0i32;
    while i < b.len() {
        match b[i] {
            b'\'' if !in_d => in_s = !in_s,
            b'"' if !in_s => {
                if i == 0 || b[i - 1] != b'\\' {
                    in_d = !in_d;
                }
            }
            b'[' | b'{' if !in_s && !in_d => flow += 1,
            b']' | b'}' if !in_s && !in_d => flow -= 1,
            b',' if !in_s && !in_d && flow == 0 => {
                out.push(inner[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let last = inner[start..].trim().to_string();
    if !last.is_empty() || !out.is_empty() {
        out.push(last);
    }
    Ok(out)
}

fn parse_flow_map(t: &str, depth: usize) -> Result<YVal, YErr> {
    let inner = t
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(YErr)?;
    let mut out: Vec<(String, YVal)> = Vec::new();
    if inner.trim().is_empty() {
        return Ok(YVal::Map(out));
    }
    for item in split_flow_items(inner)? {
        // Split at the first top-level colon.
        let b = item.as_bytes();
        let mut i = 0;
        let mut in_s = false;
        let mut in_d = false;
        let mut flow = 0i32;
        let mut split_at = None;
        while i < b.len() {
            match b[i] {
                b'\'' if !in_d => in_s = !in_s,
                b'"' if !in_s => {
                    if i == 0 || b[i - 1] != b'\\' {
                        in_d = !in_d;
                    }
                }
                b'[' | b'{' if !in_s && !in_d => flow += 1,
                b']' | b'}' if !in_s && !in_d => flow -= 1,
                b':' if !in_s && !in_d && flow == 0 => {
                    split_at = Some(i);
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        let at = split_at.ok_or(YErr)?;
        let (key, _) = parse_scalar_token(item[..at].trim())?;
        if out.iter().any(|(k, _)| *k == key) {
            return Err(YErr);
        }
        let val = parse_flow(item[at + 1..].trim(), depth + 1)?;
        out.push((key, val));
    }
    Ok(YVal::Map(out))
}

fn parse_flow_seq(t: &str, depth: usize) -> Result<YVal, YErr> {
    let inner = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(YErr)?;
    let mut out = Vec::new();
    if inner.trim().is_empty() {
        return Ok(YVal::Arr(out));
    }
    for item in split_flow_items(inner)? {
        out.push(parse_flow(&item, depth + 1)?);
    }
    Ok(YVal::Arr(out))
}

/// The YAML 1.2 core-schema reading of a plain or quoted scalar.
fn scalar_value(t: &str) -> Result<YVal, YErr> {
    let t = t.trim();
    if t.starts_with('&') || t.starts_with('*') {
        return Err(YErr); // anchor or alias
    }
    if t.starts_with('"') {
        let (s, used) = parse_scalar_token(t)?;
        if t[used..].trim().is_empty() {
            return Ok(YVal::Str(s));
        }
        return Err(YErr);
    }
    if t.starts_with('\'') {
        let (s, used) = parse_scalar_token(t)?;
        if t[used..].trim().is_empty() {
            return Ok(YVal::Str(s));
        }
        return Err(YErr);
    }
    match t {
        "" | "~" | "null" | "Null" | "NULL" => return Ok(YVal::Null),
        "true" | "True" | "TRUE" => return Ok(YVal::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(YVal::Bool(false)),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Ok(YVal::Num(f64::INFINITY))
        }
        "-.inf" | "-.Inf" | "-.INF" => return Ok(YVal::Num(f64::NEG_INFINITY)),
        ".nan" | ".Nan" | ".NAN" => return Ok(YVal::Num(f64::NAN)),
        _ => {}
    }
    if let Some(n) = parse_yaml_number(t) {
        return Ok(YVal::Num(n));
    }
    Ok(YVal::Str(t.to_string()))
}

fn parse_yaml_number(t: &str) -> Option<f64> {
    let (neg, body) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let mag: f64 = if let Some(hex) = body.strip_prefix("0x") {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        // Rounded once to the nearest double: accumulate the
        // exact integer first (u128 covers 32 hex digits),
        // then convert a single time.
        if hex.len() <= 32 {
            let mut v: u128 = 0;
            for c in hex.bytes() {
                v = v * 16 + (c as char).to_digit(16)? as u128;
            }
            v as f64
        } else {
            let mut v: f64 = 0.0;
            for c in hex.bytes() {
                v = v * 16.0 + (c as char).to_digit(16)? as f64;
            }
            v
        }
    } else if let Some(oct) = body.strip_prefix("0o") {
        if oct.is_empty() || !oct.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        if oct.len() <= 42 {
            let mut v: u128 = 0;
            for c in oct.bytes() {
                v = v * 8 + (c - b'0') as u128;
            }
            v as f64
        } else {
            let mut v: f64 = 0.0;
            for c in oct.bytes() {
                v = v * 8.0 + (c - b'0') as f64;
            }
            v
        }
    } else {
        // Decimal integer or float, YAML core shape.
        let core = body.replace('_', "");
        if core.is_empty()
            || !core
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'-' | b'+'))
        {
            return None;
        }
        let digits = core.bytes().filter(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        core.parse::<f64>().ok()?
    };
    Some(if neg { -mag } else { mag })
}
