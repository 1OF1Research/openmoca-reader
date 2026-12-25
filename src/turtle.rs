// A Turtle parser for the structure layer, written for this Reader from
// the Turtle grammar as the corpus's fixtures exercise it: prefix
// directives, absolute and prefixed IRIs, predicate-object lists with
// `;` and `,`, blank-node property lists, collections (expanded to
// first/rest chains), and literals with language tags and datatypes.
// Nesting beyond 64 levels is a parse failure, as the contract's fixed
// nesting bound requires.

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Term {
    Iri(String),
    BNode(u32),
    Lit {
        value: String,
        lang: Option<String>,
        datatype: Option<String>,
    },
    Bool(bool),
    Num(String),
}

pub type Triple = (Term, Term, Term);

pub const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
pub const RDF_FIRST: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#first";
pub const RDF_REST: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#rest";
pub const RDF_NIL: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#nil";
pub const SKOS: &str = "http://www.w3.org/2004/02/skos/core#";
pub const DCT: &str = "http://purl.org/dc/terms/";
pub const OWL_DEPRECATED: &str = "http://www.w3.org/2002/07/owl#deprecated";
pub const OWL_IMPORTS: &str = "http://www.w3.org/2002/07/owl#imports";

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Iri(String),
    PName(String, String), // prefix, local (local may be empty)
    Str(String),
    Lang(String),
    Punct(char),
    Word(String), // numbers, true, false, a, blank-node labels
    Eof,
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
}

impl Lexer {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn peek2(&self) -> Option<char> {
        self.chars.get(self.pos + 1).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn skip_ws_comments(&mut self) {
        loop {
            match self.peek() {
                Some(c) if c.is_whitespace() => {
                    self.pos += 1;
                }
                Some('#') => {
                    while let Some(c) = self.peek() {
                        if c == '\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '%' | '~' | ':')
}

fn lex(text: &str) -> Result<Vec<Tok>, ()> {
    let mut lx = Lexer {
        chars: text.chars().collect(),
        pos: 0,
    };
    let mut toks = Vec::new();
    loop {
        lx.skip_ws_comments();
        let c = match lx.peek() {
            None => {
                toks.push(Tok::Eof);
                return Ok(toks);
            }
            Some(c) => c,
        };
        match c {
            '<' => {
                lx.bump();
                let mut s = String::new();
                loop {
                    match lx.bump() {
                        None => return Err(()),
                        Some('>') => break,
                        Some('\\') => match lx.bump() {
                            Some('u') => {
                                let h: String = (0..4).filter_map(|_| lx.bump()).collect();
                                let v = u32::from_str_radix(&h, 16).map_err(|_| ())?;
                                s.push(char::from_u32(v).ok_or(())?);
                            }
                            Some('U') => {
                                let h: String = (0..8).filter_map(|_| lx.bump()).collect();
                                let v = u32::from_str_radix(&h, 16).map_err(|_| ())?;
                                s.push(char::from_u32(v).ok_or(())?);
                            }
                            _ => return Err(()),
                        },
                        Some(ch) => s.push(ch),
                    }
                }
                toks.push(Tok::Iri(s));
            }
            '"' => {
                lx.bump();
                let triple = lx.peek() == Some('"') && lx.peek2() == Some('"');
                if triple {
                    lx.bump();
                    lx.bump();
                }
                let mut s = String::new();
                loop {
                    match lx.bump() {
                        None => return Err(()),
                        Some('"') => {
                            if triple {
                                if lx.peek() == Some('"') && lx.peek2() == Some('"') {
                                    lx.bump();
                                    lx.bump();
                                    break;
                                }
                                s.push('"');
                            } else {
                                break;
                            }
                        }
                        Some('\\') => match lx.bump() {
                            Some('n') => s.push('\n'),
                            Some('t') => s.push('\t'),
                            Some('r') => s.push('\r'),
                            Some('"') => s.push('"'),
                            Some('\\') => s.push('\\'),
                            Some('u') => {
                                let h: String = (0..4).filter_map(|_| lx.bump()).collect();
                                let v = u32::from_str_radix(&h, 16).map_err(|_| ())?;
                                s.push(char::from_u32(v).ok_or(())?);
                            }
                            Some('U') => {
                                let h: String = (0..8).filter_map(|_| lx.bump()).collect();
                                let v = u32::from_str_radix(&h, 16).map_err(|_| ())?;
                                s.push(char::from_u32(v).ok_or(())?);
                            }
                            _ => return Err(()),
                        },
                        Some(ch) => s.push(ch),
                    }
                }
                toks.push(Tok::Str(s));
            }
            '@' => {
                lx.bump();
                let mut w = String::new();
                while let Some(c) = lx.peek() {
                    if c.is_alphanumeric() || c == '-' {
                        w.push(c);
                        lx.bump();
                    } else {
                        break;
                    }
                }
                toks.push(Tok::Lang(w));
            }
            '^' => {
                lx.bump();
                if lx.bump() != Some('^') {
                    return Err(());
                }
                toks.push(Tok::Punct('^'));
            }
            '.' | ';' | ',' | '[' | ']' | '(' | ')' => {
                // A '.' that starts a number is part of the number.
                if c == '.' {
                    if let Some(n) = lx.peek2() {
                        if n.is_ascii_digit() {
                            let mut w = String::new();
                            while let Some(c) = lx.peek() {
                                if c.is_ascii_digit()
                                    || c == '.'
                                    || c == 'e'
                                    || c == 'E'
                                    || c == '+'
                                    || c == '-'
                                {
                                    w.push(c);
                                    lx.bump();
                                } else {
                                    break;
                                }
                            }
                            toks.push(Tok::Word(w));
                            continue;
                        }
                    }
                }
                lx.bump();
                toks.push(Tok::Punct(c));
            }
            _ => {
                // Prefixed name, keyword, number, blank node label.
                let mut w = String::new();
                while let Some(c) = lx.peek() {
                    if c == '\\' {
                        // An escape inside a prefixed name: the escaped
                        // character is part of the name (so an escaped
                        // '#' is not a comment).
                        lx.bump();
                        match lx.bump() {
                            Some('u') => {
                                let h: String =
                                    (0..4).filter_map(|_| lx.bump()).collect();
                                let v =
                                    u32::from_str_radix(&h, 16).map_err(|_| ())?;
                                w.push(char::from_u32(v).ok_or(())?);
                            }
                            Some('U') => {
                                let h: String =
                                    (0..8).filter_map(|_| lx.bump()).collect();
                                let v =
                                    u32::from_str_radix(&h, 16).map_err(|_| ())?;
                                w.push(char::from_u32(v).ok_or(())?);
                            }
                            Some(escaped) => w.push(escaped),
                            None => return Err(()),
                        }
                        continue;
                    }
                    if is_name_char(c) || c == '/' {
                        // '/' only inside a blank label or local part is
                        // unusual; stop at it unless after '_:'.
                        if c == '/' && !w.starts_with("_:") {
                            break;
                        }
                        w.push(c);
                        lx.bump();
                    } else {
                        break;
                    }
                }
                if w.is_empty() {
                    return Err(());
                }
                // Trailing '.' belongs to the statement terminator.
                let mut trailing_dots = 0;
                while w.ends_with('.') {
                    w.pop();
                    trailing_dots += 1;
                }
                if w.starts_with("_:") {
                    toks.push(Tok::Word(w));
                } else if let Some(colon) = w.find(':') {
                    let (p, l) = w.split_at(colon);
                    toks.push(Tok::PName(p.to_string(), l[1..].to_string()));
                } else {
                    toks.push(Tok::Word(w));
                }
                for _ in 0..trailing_dots {
                    toks.push(Tok::Punct('.'));
                }
            }
        }
    }
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    prefixes: Vec<(String, String)>,
    triples: Vec<Triple>,
    next_bnode: u32,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }
    fn bump(&mut self) -> Tok {
        let t = self.toks[self.pos.min(self.toks.len() - 1)].clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }
    fn fresh_bnode(&mut self) -> Term {
        let id = self.next_bnode;
        self.next_bnode += 1;
        Term::BNode(id)
    }
    fn resolve(&self, prefix: &str, local: &str) -> Result<String, ()> {
        self.prefixes
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, ns)| format!("{}{}", ns, local))
            .ok_or(())
    }
    fn iri_of(&mut self, t: &Tok) -> Result<Term, ()> {
        match t {
            Tok::Iri(s) => Ok(Term::Iri(s.clone())),
            Tok::PName(p, l) => Ok(Term::Iri(self.resolve(p, l)?)),
            Tok::Word(w) if w == "a" => Ok(Term::Iri(RDF_TYPE.to_string())),
            Tok::Word(w) if w.starts_with("_:") => {
                // Labelled blank nodes keep one identity per label per doc.
                Ok(Term::Iri(format!("\u{1}blank:{}", &w[2..])))
            }
            _ => Err(()),
        }
    }

    fn parse_doc(&mut self) -> Result<(), ()> {
        loop {
            match self.peek().clone() {
                Tok::Eof => return Ok(()),
                Tok::Lang(w) if w == "prefix" => {
                    self.bump();
                    let (p, ns) = match (self.bump(), self.bump()) {
                        (Tok::PName(p, _), Tok::Iri(ns)) => (p, ns),
                        _ => return Err(()),
                    };
                    self.prefixes.push((p, ns));
                    if self.bump() != Tok::Punct('.') {
                        return Err(());
                    }
                }
                Tok::Word(w) if w == "PREFIX" => {
                    self.bump();
                    let (p, ns) = match (self.bump(), self.bump()) {
                        (Tok::PName(p, _), Tok::Iri(ns)) => (p, ns),
                        _ => return Err(()),
                    };
                    self.prefixes.push((p, ns));
                }
                Tok::Lang(w) if w == "base" => {
                    self.bump();
                    self.bump(); // base IRI: unused by the structure terms
                    if self.bump() != Tok::Punct('.') {
                        return Err(());
                    }
                }
                _ => {
                    self.parse_triples()?;
                }
            }
        }
    }

    fn parse_triples(&mut self) -> Result<(), ()> {
        let subject = self.parse_subject()?;
        self.parse_pred_obj_list(Some(subject))?;
        if self.bump() != Tok::Punct('.') {
            return Err(());
        }
        Ok(())
    }

    fn parse_subject(&mut self) -> Result<Term, ()> {
        match self.peek().clone() {
            Tok::Punct('[') => {
                self.bump();
                let b = self.fresh_bnode();
                self.depth += 1;
                if self.depth > 64 {
                    return Err(());
                }
                if *self.peek() != Tok::Punct(']') {
                    self.parse_pred_obj_list(Some(b.clone()))?;
                }
                if self.bump() != Tok::Punct(']') {
                    return Err(());
                }
                self.depth -= 1;
                Ok(b)
            }
            Tok::Punct('(') => self.parse_collection(),
            t => {
                self.bump();
                self.iri_of(&t)
            }
        }
    }

    fn parse_collection(&mut self) -> Result<Term, ()> {
        // Current token is '('.
        self.bump();
        self.depth += 1;
        if self.depth > 64 {
            return Err(());
        }
        if *self.peek() == Tok::Punct(')') {
            self.bump();
            self.depth -= 1;
            return Ok(Term::Iri(RDF_NIL.to_string()));
        }
        let head = self.fresh_bnode();
        let mut cell = head.clone();
        loop {
            let item = self.parse_object()?;
            self.triples
                .push((cell.clone(), Term::Iri(RDF_FIRST.to_string()), item));
            if *self.peek() == Tok::Punct(')') {
                self.bump();
                self.triples.push((
                    cell.clone(),
                    Term::Iri(RDF_REST.to_string()),
                    Term::Iri(RDF_NIL.to_string()),
                ));
                break;
            }
            let next = self.fresh_bnode();
            self.triples
                .push((cell.clone(), Term::Iri(RDF_REST.to_string()), next.clone()));
            cell = next;
        }
        self.depth -= 1;
        Ok(head)
    }

    fn parse_pred_obj_list(&mut self, subject: Option<Term>) -> Result<(), ()> {
        let subject = subject.ok_or(())?;
        loop {
            let verb = match self.peek().clone() {
                Tok::Word(w) if w == "a" => {
                    self.bump();
                    Term::Iri(RDF_TYPE.to_string())
                }
                t => {
                    self.bump();
                    self.iri_of(&t)?
                }
            };
            loop {
                let obj = self.parse_object()?;
                self.triples.push((subject.clone(), verb.clone(), obj));
                if *self.peek() == Tok::Punct(',') {
                    self.bump();
                    continue;
                }
                break;
            }
            if *self.peek() == Tok::Punct(';') {
                self.bump();
                if matches!(self.peek(), Tok::Punct('.') | Tok::Punct(']')) {
                    break;
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_object(&mut self) -> Result<Term, ()> {
        match self.peek().clone() {
            Tok::Punct('[') | Tok::Punct('(') => self.parse_subject(),
            Tok::Str(s) => {
                self.bump();
                let mut lang = None;
                let mut datatype = None;
                match self.peek().clone() {
                    Tok::Lang(l) => {
                        self.bump();
                        lang = Some(l.to_ascii_lowercase());
                    }
                    Tok::Punct('^') => {
                        self.bump();
                        let t = self.bump();
                        match self.iri_of(&t)? {
                            Term::Iri(i) => datatype = Some(i),
                            _ => return Err(()),
                        }
                    }
                    _ => {}
                }
                Ok(Term::Lit {
                    value: s,
                    lang,
                    datatype,
                })
            }
            Tok::Word(w) => {
                self.bump();
                match w.as_str() {
                    "true" => Ok(Term::Bool(true)),
                    "false" => Ok(Term::Bool(false)),
                    _ if w.chars().next().map(|c| c.is_ascii_digit() || c == '-' || c == '+' || c == '.') == Some(true) => {
                        Ok(Term::Num(w))
                    }
                    _ => self.iri_of(&Tok::Word(w)),
                }
            }
            t => {
                self.bump();
                self.iri_of(&t)
            }
        }
    }
}

/// Parse a Turtle document into triples. Err(()) on any parse failure,
/// including nesting past 64 levels.
pub fn parse_turtle(text: &str) -> Result<Vec<Triple>, ()> {
    let toks = lex(text)?;
    let mut p = Parser {
        toks,
        pos: 0,
        prefixes: Vec::new(),
        triples: Vec::new(),
        next_bnode: 0,
        depth: 0,
    };
    p.parse_doc()?;
    Ok(p.triples)
}
