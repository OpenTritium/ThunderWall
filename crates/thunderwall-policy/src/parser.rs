//! Strict CEL-subset recursive-descent parser and static type checker.

use std::fmt;
use std::net::IpAddr;

use thunderwall_common::IpCidr;

use crate::ir::{self, CmpOp, ExprArena, ExprNode, FieldId, FieldType, StrOp};

/// Maximum permitted nesting depth for parentheses and unary `!`.
pub const MAX_EXPR_DEPTH: usize = 32;

/// Maximum permitted compiled AST nodes per rule expression.
pub const MAX_EXPR_NODES: usize = 4096;

/// Category of parse or static type-check error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseErrorKind {
    SyntaxError,
    UnknownField,
    TypeMismatch,
    InvalidLiteral,
    InvalidCidr,
    ExprTooDeep,
    ExprTooComplex,
}

/// Structured error produced by the CEL-subset parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub kind: ParseErrorKind,
    pub detail: String,
}

impl ParseError {
    fn new(kind: ParseErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for ParseError {}

/// Standalone parsed expression with its own backing [`ExprArena`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedExpr {
    pub root: u32,
    pub needed_facts: u32,
    pub arena: ExprArena,
}

/// Parses a CEL-subset expression into a standalone [`ParsedExpr`].
///
/// # Errors
/// Returns [`ParseError`] on syntax errors, unknown fields, type mismatches,
/// invalid literals/CIDRs, or expressions exceeding [`MAX_EXPR_DEPTH`] / [`MAX_EXPR_NODES`].
pub fn parse_expr(input: &str) -> Result<ParsedExpr, ParseError> {
    let mut arena = ExprArena::default();
    let (root, needed_facts) = parse_into_arena(input, &mut arena)?;
    Ok(ParsedExpr {
        root,
        needed_facts,
        arena,
    })
}

/// Parses a CEL-subset expression directly into an existing [`ExprArena`].
///
/// Returns `(root_node_index, needed_facts_bitmask)`. On error, `arena` is restored
/// to its prior state.
///
/// # Errors
/// Returns [`ParseError`] on invalid syntax, unknown fields, type errors, or `DoS` limit breaches.
pub fn parse_into_arena(input: &str, arena: &mut ExprArena) -> Result<(u32, u32), ParseError> {
    if input.trim().is_empty() {
        return Err(ParseError::new(
            ParseErrorKind::SyntaxError,
            "expression is empty",
        ));
    }
    let tokens = tokenize(input)?;
    let checkpoint = ir::checkpoint(arena);
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
        nodes_added: 0,
        needed_facts: 0,
        arena,
    };
    let result = (|| {
        let root = parser.parse_or()?;
        if let Some(tok) = parser.peek() {
            return Err(ParseError::new(
                ParseErrorKind::SyntaxError,
                format!("unexpected trailing token {tok:?}"),
            ));
        }
        Ok((root, parser.needed_facts))
    })();
    if result.is_err() {
        ir::restore(arena, checkpoint);
    }
    result
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Dot,
    Bang,
    AndAnd,
    OrOr,
    EqEq,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    True,
    False,
    Int(u64),
    Str(String),
    Ident(String),
}

fn tokenize(input: &str) -> Result<Vec<Token>, ParseError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some((tok, next)) = lex_punct(bytes, i) {
            tokens.push(tok);
            i = next;
        } else if b == b'\'' || b == b'"' {
            let (s, next) = lex_string(input, i, b as char)?;
            tokens.push(Token::Str(s));
            i = next;
        } else if b.is_ascii_digit() {
            let (v, next) = lex_u64(input, i)?;
            tokens.push(Token::Int(v));
            i = next;
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let (tok, next) = lex_word(input, i);
            tokens.push(tok);
            i = next;
        } else {
            return Err(ParseError::new(
                ParseErrorKind::SyntaxError,
                format!(
                    "unexpected character {:?} at byte {i}",
                    input[i..].chars().next()
                ),
            ));
        }
    }

    Ok(tokens)
}

fn lex_punct(bytes: &[u8], i: usize) -> Option<(Token, usize)> {
    let next = bytes.get(i + 1).copied();
    let (tok, width) = match (bytes[i], next) {
        (b'(', _) => (Token::LParen, 1),
        (b')', _) => (Token::RParen, 1),
        (b'[', _) => (Token::LBracket, 1),
        (b']', _) => (Token::RBracket, 1),
        (b',', _) => (Token::Comma, 1),
        (b'.', _) => (Token::Dot, 1),
        (b'!', Some(b'=')) => (Token::BangEq, 2),
        (b'!', _) => (Token::Bang, 1),
        (b'=', Some(b'=')) => (Token::EqEq, 2),
        (b'&', Some(b'&')) => (Token::AndAnd, 2),
        (b'|', Some(b'|')) => (Token::OrOr, 2),
        (b'<', Some(b'=')) => (Token::Le, 2),
        (b'<', _) => (Token::Lt, 1),
        (b'>', Some(b'=')) => (Token::Ge, 2),
        (b'>', _) => (Token::Gt, 1),
        _ => return None,
    };
    Some((tok, i + width))
}

fn lex_word(input: &str, start: usize) -> (Token, usize) {
    let bytes = input.as_bytes();
    let mut i = start;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    let tok = match &input[start..i] {
        "true" => Token::True,
        "false" => Token::False,
        "in" => Token::In,
        word => Token::Ident(word.to_string()),
    };
    (tok, i)
}

fn lex_string(input: &str, start: usize, quote: char) -> Result<(String, usize), ParseError> {
    let mut out = String::new();
    let mut chars = input[start + 1..].char_indices();
    while let Some((rel_idx, ch)) = chars.next() {
        if ch == quote {
            let next = start + 1 + rel_idx + ch.len_utf8();
            return Ok((out, next));
        }
        if ch == '\\' {
            let (_, escaped) = chars.next().ok_or_else(|| {
                ParseError::new(ParseErrorKind::SyntaxError, "unterminated escape sequence")
            })?;
            match escaped {
                '\\' => out.push('\\'),
                '\'' => out.push('\''),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => {
                    return Err(ParseError::new(
                        ParseErrorKind::SyntaxError,
                        format!("unsupported escape sequence \\{other}"),
                    ));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Err(ParseError::new(
        ParseErrorKind::SyntaxError,
        "unterminated string literal",
    ))
}

fn lex_u64(input: &str, start: usize) -> Result<(u64, usize), ParseError> {
    let bytes = input.as_bytes();
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        return Err(ParseError::new(
            ParseErrorKind::InvalidLiteral,
            format!("invalid numeric literal starting at byte {start}"),
        ));
    }
    let slice = &input[start..i];
    let val = slice.parse::<u64>().map_err(|_| {
        ParseError::new(
            ParseErrorKind::InvalidLiteral,
            format!("integer literal out of u64 range: {slice}"),
        )
    })?;
    Ok((val, i))
}

enum Operand {
    Field(FieldId),
    BoolLit(bool),
    U64Lit(u64),
    StrLit(String),
    Expr(u32),
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
    nodes_added: usize,
    needed_facts: u32,
    arena: &'a mut ExprArena,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &Token) -> Result<(), ParseError> {
        match self.next() {
            Some(tok) if tok == expected => Ok(()),
            Some(tok) => Err(ParseError::new(
                ParseErrorKind::SyntaxError,
                format!("expected {expected:?}, found {tok:?}"),
            )),
            None => Err(ParseError::new(
                ParseErrorKind::SyntaxError,
                format!("expected {expected:?}, found end of expression"),
            )),
        }
    }

    fn push_node(&mut self, node: ExprNode) -> Result<u32, ParseError> {
        self.nodes_added += 1;
        if self.nodes_added > MAX_EXPR_NODES {
            return Err(ParseError::new(
                ParseErrorKind::ExprTooComplex,
                format!("expression exceeds {MAX_EXPR_NODES} nodes"),
            ));
        }
        Ok(ir::push_node(self.arena, node))
    }

    fn enter_depth(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err(ParseError::new(
                ParseErrorKind::ExprTooDeep,
                format!("expression nesting depth exceeds {MAX_EXPR_DEPTH}"),
            ));
        }
        Ok(())
    }

    fn parse_or(&mut self) -> Result<u32, ParseError> {
        let mut terms = vec![self.parse_and()?];
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.pos += 1;
            terms.push(self.parse_and()?);
        }
        // Fold right-associatively so long chains evaluate left-to-right in O(1) stack.
        let mut acc = terms.pop().expect("at least one term");
        while let Some(lhs) = terms.pop() {
            acc = self.push_node(ExprNode::Or(lhs, acc))?;
        }
        Ok(acc)
    }

    fn parse_and(&mut self) -> Result<u32, ParseError> {
        let mut terms = vec![self.parse_not()?];
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.pos += 1;
            terms.push(self.parse_not()?);
        }
        let mut acc = terms.pop().expect("at least one term");
        while let Some(lhs) = terms.pop() {
            acc = self.push_node(ExprNode::And(lhs, acc))?;
        }
        Ok(acc)
    }

    fn parse_not(&mut self) -> Result<u32, ParseError> {
        let mut bangs = 0usize;
        while matches!(self.peek(), Some(Token::Bang)) {
            self.pos += 1;
            self.enter_depth()?;
            bangs += 1;
        }
        let mut node = self.parse_comparison()?;
        for _ in 0..bangs {
            node = self.push_node(ExprNode::Not(node))?;
            self.depth -= 1;
        }
        Ok(node)
    }

    fn parse_comparison(&mut self) -> Result<u32, ParseError> {
        let lhs = self.parse_primary()?;
        match self.peek() {
            Some(Token::Dot) => self.parse_method_call(&lhs),
            Some(Token::In) => self.parse_in_expr(&lhs),
            Some(Token::EqEq | Token::BangEq | Token::Lt | Token::Le | Token::Gt | Token::Ge) => {
                let op = match self.next().expect("checked") {
                    Token::EqEq => CmpOp::Eq,
                    Token::BangEq => CmpOp::Ne,
                    Token::Lt => CmpOp::Lt,
                    Token::Le => CmpOp::Le,
                    Token::Gt => CmpOp::Gt,
                    Token::Ge => CmpOp::Ge,
                    _ => unreachable!(),
                };
                let rhs = self.parse_primary()?;
                self.compile_binary_cmp(lhs, op, rhs)
            }
            _ => match lhs {
                Operand::Field(field) if field.field_type() == FieldType::Bool => {
                    self.needed_facts |= field.required_fact_bit();
                    self.push_node(ExprNode::CmpBool { field, eq: true })
                }
                Operand::Field(field) => Err(ParseError::new(
                    ParseErrorKind::TypeMismatch,
                    format!(
                        "field '{}' has type {:?} and requires a comparison",
                        field.name(),
                        field.field_type()
                    ),
                )),
                Operand::BoolLit(b) => self.push_node(ExprNode::BoolLit(b)),
                Operand::Expr(idx) => Ok(idx),
                Operand::U64Lit(_) | Operand::StrLit(_) => Err(ParseError::new(
                    ParseErrorKind::TypeMismatch,
                    "expected boolean expression",
                )),
            },
        }
    }

    fn parse_method_call(&mut self, lhs: &Operand) -> Result<u32, ParseError> {
        self.expect(&Token::Dot)?;
        let method = match self.next() {
            Some(Token::Ident(name)) => name.clone(),
            other => {
                return Err(ParseError::new(
                    ParseErrorKind::SyntaxError,
                    format!("expected method name after '.', found {other:?}"),
                ));
            }
        };
        let is_dataset = method == "inDataSet";
        let op = match method.as_str() {
            "startsWith" => Some(StrOp::StartsWith),
            "endsWith" => Some(StrOp::EndsWith),
            "contains" => Some(StrOp::Contains),
            "inDataSet" => None,
            other => {
                return Err(ParseError::new(
                    ParseErrorKind::SyntaxError,
                    format!("unsupported method '{other}'"),
                ));
            }
        };
        let Operand::Field(field) = *lhs else {
            return Err(ParseError::new(
                ParseErrorKind::TypeMismatch,
                format!("method '{method}' requires a string field receiver"),
            ));
        };
        if field.field_type() != FieldType::Str {
            return Err(ParseError::new(
                ParseErrorKind::TypeMismatch,
                format!(
                    "method '{method}' cannot be called on field '{}' of type {:?}",
                    field.name(),
                    field.field_type()
                ),
            ));
        }
        self.expect(&Token::LParen)?;
        let arg = match self.next() {
            Some(Token::Str(s)) => s.clone(),
            Some(tok) => {
                return Err(ParseError::new(
                    ParseErrorKind::TypeMismatch,
                    format!("method '{method}' expects a string literal, found {tok:?}"),
                ));
            }
            None => {
                return Err(ParseError::new(
                    ParseErrorKind::SyntaxError,
                    "unterminated method call",
                ));
            }
        };
        self.expect(&Token::RParen)?;
        if is_dataset {
            let kind = field.dataset_kind().ok_or_else(|| {
                ParseError::new(
                    ParseErrorKind::TypeMismatch,
                    format!(
                        "method '{method}' is not supported on field '{}'",
                        field.name()
                    ),
                )
            })?;
            kind.validate_id(&arg)
                .map_err(|detail| ParseError::new(ParseErrorKind::InvalidLiteral, detail))?;
            self.needed_facts |= field.required_fact_bit();
            let set_range = ir::push_str(self.arena, &arg);
            return self.push_node(ExprNode::InDataSet { field, set_range });
        }
        self.needed_facts |= field.required_fact_bit();
        let range = ir::push_str(self.arena, &arg);
        self.push_node(ExprNode::CmpStr {
            field,
            op: op.expect("non-dataset method has StrOp"),
            range,
            ignore_case: field.is_case_insensitive_str(),
        })
    }

    fn parse_in_expr(&mut self, lhs: &Operand) -> Result<u32, ParseError> {
        self.expect(&Token::In)?;
        let Operand::Field(field) = *lhs else {
            return Err(ParseError::new(
                ParseErrorKind::TypeMismatch,
                "'in' requires a field on the left-hand side",
            ));
        };
        self.expect(&Token::LBracket)?;
        if matches!(self.peek(), Some(Token::RBracket)) {
            if field.field_type() == FieldType::Bool {
                return Err(ParseError::new(
                    ParseErrorKind::TypeMismatch,
                    "'in' is not supported for boolean fields",
                ));
            }
            self.pos += 1;
            return self.push_node(ExprNode::BoolLit(false));
        }
        match field.field_type() {
            FieldType::U64 => self.parse_in_u64_list(field),
            FieldType::Str => self.parse_in_str_list(field),
            FieldType::Ip => self.parse_in_cidr_list(field),
            FieldType::Bool => Err(ParseError::new(
                ParseErrorKind::TypeMismatch,
                format!("'in' is not supported for boolean field '{}'", field.name()),
            )),
        }
    }

    fn parse_bracketed_list<T>(
        &mut self,
        mut elem: impl FnMut(&mut Self) -> Result<T, ParseError>,
    ) -> Result<Vec<T>, ParseError> {
        let mut values = Vec::new();
        loop {
            if self.peek().is_none() {
                return Err(ParseError::new(
                    ParseErrorKind::SyntaxError,
                    "unterminated list literal",
                ));
            }
            values.push(elem(self)?);
            if matches!(self.peek(), Some(Token::Comma)) {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.expect(&Token::RBracket)?;
        Ok(values)
    }

    fn parse_in_u64_list(&mut self, field: FieldId) -> Result<u32, ParseError> {
        let values = self.parse_bracketed_list(|this| match this.next() {
            Some(Token::Int(v)) => Ok(*v),
            Some(Token::Str(s)) if is_symbolic_u64_field(field) => parse_symbolic_u64(field, s),
            Some(tok) => Err(ParseError::new(
                ParseErrorKind::TypeMismatch,
                format!(
                    "expected integer literal in list for '{}', found {tok:?}",
                    field.name()
                ),
            )),
            None => unreachable!("checked before calling elem"),
        })?;
        self.needed_facts |= field.required_fact_bit();
        let range = ir::push_u64_list(self.arena, &values);
        self.push_node(ExprNode::InU64List { field, range })
    }

    fn parse_in_str_list(&mut self, field: FieldId) -> Result<u32, ParseError> {
        let values = self.parse_bracketed_list(|this| match this.next() {
            Some(Token::Str(s)) => Ok(s.clone()),
            Some(tok) => Err(ParseError::new(
                ParseErrorKind::TypeMismatch,
                format!(
                    "expected string literal in list for '{}', found {tok:?}",
                    field.name()
                ),
            )),
            None => unreachable!("checked before calling elem"),
        })?;
        self.needed_facts |= field.required_fact_bit();
        let range = ir::push_str_list(self.arena, &values);
        self.push_node(ExprNode::InStrList {
            field,
            range,
            ignore_case: field.is_case_insensitive_str(),
        })
    }

    fn parse_in_cidr_list(&mut self, field: FieldId) -> Result<u32, ParseError> {
        let values = self.parse_bracketed_list(|this| match this.next() {
            Some(Token::Str(s)) => IpCidr::parse_ip_or_cidr(s)
                .map_err(|err| ParseError::new(ParseErrorKind::InvalidCidr, err.to_string())),
            Some(tok) => Err(ParseError::new(
                ParseErrorKind::TypeMismatch,
                format!(
                    "expected IP/CIDR string literal for '{}', found {tok:?}",
                    field.name()
                ),
            )),
            None => unreachable!("checked before calling elem"),
        })?;
        self.needed_facts |= field.required_fact_bit();
        let range = ir::push_cidr_list(self.arena, &values);
        self.push_node(ExprNode::InCidrList { field, range })
    }

    fn compile_binary_cmp(
        &mut self,
        lhs: Operand,
        op: CmpOp,
        rhs: Operand,
    ) -> Result<u32, ParseError> {
        match (lhs, rhs) {
            (Operand::Field(field), other) => self.compile_field_cmp(field, op, other),
            (other, Operand::Field(field)) => self.compile_field_cmp(field, flip_cmp(op), other),
            (Operand::BoolLit(a), Operand::BoolLit(b)) => match op {
                CmpOp::Eq => self.push_node(ExprNode::BoolLit(a == b)),
                CmpOp::Ne => self.push_node(ExprNode::BoolLit(a != b)),
                _ => Err(ParseError::new(
                    ParseErrorKind::TypeMismatch,
                    "ordering operators are not supported for booleans",
                )),
            },
            (Operand::U64Lit(a), Operand::U64Lit(b)) => {
                self.push_node(ExprNode::BoolLit(op.eval_u64(a, b)))
            }
            (Operand::StrLit(a), Operand::StrLit(b)) => match op {
                CmpOp::Eq => self.push_node(ExprNode::BoolLit(a == b)),
                CmpOp::Ne => self.push_node(ExprNode::BoolLit(a != b)),
                _ => Err(ParseError::new(
                    ParseErrorKind::TypeMismatch,
                    "ordering operators are not supported for strings",
                )),
            },
            _ => Err(ParseError::new(
                ParseErrorKind::TypeMismatch,
                "incompatible operands in comparison",
            )),
        }
    }

    fn compile_field_cmp(
        &mut self,
        field: FieldId,
        op: CmpOp,
        rhs: Operand,
    ) -> Result<u32, ParseError> {
        let node = match (field.field_type(), rhs) {
            (FieldType::Bool, Operand::BoolLit(value)) => match op {
                CmpOp::Eq => ExprNode::CmpBool { field, eq: value },
                CmpOp::Ne => ExprNode::CmpBool { field, eq: !value },
                _ => {
                    return Err(ParseError::new(
                        ParseErrorKind::TypeMismatch,
                        format!(
                            "ordering operator {op:?} invalid for boolean field '{}'",
                            field.name()
                        ),
                    ));
                }
            },
            (FieldType::U64, Operand::U64Lit(value)) => ExprNode::CmpU64 { field, op, value },
            (FieldType::U64, Operand::StrLit(value)) if is_symbolic_u64_field(field) => {
                compile_symbolic_u64_cmp(field, op, &value)?
            }
            (FieldType::Str, Operand::StrLit(value)) => {
                let str_op = match op {
                    CmpOp::Eq => StrOp::Eq,
                    CmpOp::Ne => StrOp::Ne,
                    _ => {
                        return Err(ParseError::new(
                            ParseErrorKind::TypeMismatch,
                            format!(
                                "ordering operator {op:?} invalid for string field '{}'",
                                field.name()
                            ),
                        ));
                    }
                };
                let range = ir::push_str(self.arena, &value);
                ExprNode::CmpStr {
                    field,
                    op: str_op,
                    range,
                    ignore_case: field.is_case_insensitive_str(),
                }
            }
            (FieldType::Ip, Operand::StrLit(value)) => {
                let eq = match op {
                    CmpOp::Eq => true,
                    CmpOp::Ne => false,
                    _ => {
                        return Err(ParseError::new(
                            ParseErrorKind::TypeMismatch,
                            format!(
                                "ordering operator {op:?} invalid for IP field '{}'",
                                field.name()
                            ),
                        ));
                    }
                };
                let ip = value.parse::<IpAddr>().map_err(|_| {
                    ParseError::new(
                        ParseErrorKind::InvalidLiteral,
                        format!("invalid IP literal {value:?} for field '{}'", field.name()),
                    )
                })?;
                let (addr, ip_version) = match ip {
                    IpAddr::V4(v4) => {
                        let mut buf = [0u8; 16];
                        buf[..4].copy_from_slice(&v4.octets());
                        (buf, 4)
                    }
                    IpAddr::V6(v6) => (v6.octets(), 6),
                };
                ExprNode::CmpIp {
                    field,
                    eq,
                    addr,
                    ip_version,
                }
            }
            _ => {
                return Err(ParseError::new(
                    ParseErrorKind::TypeMismatch,
                    format!(
                        "type mismatch comparing field '{}' ({:?})",
                        field.name(),
                        field.field_type()
                    ),
                ));
            }
        };
        self.needed_facts |= field.required_fact_bit();
        self.push_node(node)
    }

    fn parse_primary(&mut self) -> Result<Operand, ParseError> {
        let tok = self.next().cloned().ok_or_else(|| {
            ParseError::new(ParseErrorKind::SyntaxError, "unexpected end of expression")
        })?;
        match tok {
            Token::LParen => {
                self.enter_depth()?;
                let inner = self.parse_or()?;
                self.expect(&Token::RParen)?;
                self.depth -= 1;
                Ok(Operand::Expr(inner))
            }
            Token::True => Ok(Operand::BoolLit(true)),
            Token::False => Ok(Operand::BoolLit(false)),
            Token::Int(v) => Ok(Operand::U64Lit(v)),
            Token::Str(s) => Ok(Operand::StrLit(s)),
            Token::Ident(first) => {
                if matches!(self.peek(), Some(Token::Dot))
                    && let Some(Token::Ident(second)) = self.tokens.get(self.pos + 1)
                {
                    let path = format!("{first}.{second}");
                    self.pos += 2;
                    let field = FieldId::from_name(&path).ok_or_else(|| {
                        ParseError::new(
                            ParseErrorKind::UnknownField,
                            format!("unknown field '{path}'"),
                        )
                    })?;
                    return Ok(Operand::Field(field));
                }
                Err(ParseError::new(
                    ParseErrorKind::UnknownField,
                    format!("unknown field '{first}'"),
                ))
            }
            other => Err(ParseError::new(
                ParseErrorKind::SyntaxError,
                format!("unexpected token {other:?}"),
            )),
        }
    }
}

const fn flip_cmp(op: CmpOp) -> CmpOp {
    match op {
        CmpOp::Eq => CmpOp::Eq,
        CmpOp::Ne => CmpOp::Ne,
        CmpOp::Lt => CmpOp::Gt,
        CmpOp::Le => CmpOp::Ge,
        CmpOp::Gt => CmpOp::Lt,
        CmpOp::Ge => CmpOp::Le,
    }
}

const fn is_symbolic_u64_field(field: FieldId) -> bool {
    matches!(
        field,
        FieldId::DnsQtype | FieldId::DnsRcode | FieldId::NdpType | FieldId::TunnelProto
    )
}

fn compile_symbolic_u64_cmp(
    field: FieldId,
    op: CmpOp,
    value: &str,
) -> Result<ExprNode, ParseError> {
    if !matches!(op, CmpOp::Eq | CmpOp::Ne) {
        return Err(ParseError::new(
            ParseErrorKind::TypeMismatch,
            format!(
                "ordering operator {op:?} invalid for symbolic '{}' value {value:?}",
                field.name()
            ),
        ));
    }
    let code = parse_symbolic_u64(field, value)?;
    Ok(ExprNode::CmpU64 {
        field,
        op,
        value: code,
    })
}

fn parse_symbolic_u64(field: FieldId, symbol: &str) -> Result<u64, ParseError> {
    let upper = symbol.to_ascii_uppercase();
    let code = match field {
        FieldId::DnsQtype => match upper.as_str() {
            "A" => Some(1),
            "NS" => Some(2),
            "CNAME" => Some(5),
            "SOA" => Some(6),
            "NULL" => Some(10),
            "PTR" => Some(12),
            "MX" => Some(15),
            "TXT" => Some(16),
            "AAAA" => Some(28),
            "SRV" => Some(33),
            "DS" => Some(43),
            "RRSIG" => Some(46),
            "NSEC" => Some(47),
            "DNSKEY" => Some(48),
            "NSEC3" => Some(50),
            "NSEC3PARAM" => Some(51),
            "HTTPS" => Some(65),
            "ANY" => Some(255),
            _ => None,
        },
        FieldId::DnsRcode => match upper.as_str() {
            "NOERROR" => Some(0),
            "FORMERR" => Some(1),
            "SERVFAIL" => Some(2),
            "NXDOMAIN" => Some(3),
            "NOTIMP" => Some(4),
            "REFUSED" => Some(5),
            _ => None,
        },
        FieldId::NdpType => match upper.as_str() {
            "RS" => Some(133),
            "RA" => Some(134),
            "NS" => Some(135),
            "NA" => Some(136),
            "REDIRECT" => Some(137),
            _ => None,
        },
        FieldId::TunnelProto => match upper.as_str() {
            "IPIP" => Some(4),
            "IPV6" | "IP6IP" | "IPV6_ENCAP" => Some(41),
            "GRE" => Some(47),
            _ => None,
        },
        _ => None,
    };
    code.ok_or_else(|| {
        ParseError::new(
            ParseErrorKind::InvalidLiteral,
            format!("unknown symbolic {} value {symbol:?}", field.name()),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_dataset_rejects_unsupported_string_fields_and_accepts_supported_fields() {
        let supported = [
            "tls.sni",
            "tls.etld1",
            "tls.ja4",
            "http.host",
            "dns.qname",
            "dns.etld1",
            "tcp.ja4t",
        ];
        for field in supported {
            let expr = format!(r#"{field}.inDataSet("x")"#);
            parse_expr(&expr).unwrap_or_else(|err| {
                panic!("expected supported dataset field '{field}' to compile, got {err}");
            });
        }

        let unsupported = [
            "http.uri",
            "ssh.software",
            "http.method",
            "tls.alpn",
            "ssh.version",
            "plugin.proto",
            "plugin.detail",
            "ndp.link_mac",
        ];
        for field in unsupported {
            let expr = format!(r#"{field}.inDataSet("x")"#);
            let err = parse_expr(&expr).unwrap_err();
            assert_eq!(
                err.kind,
                ParseErrorKind::TypeMismatch,
                "expected TypeMismatch for '{expr}', got {err}"
            );
        }
    }

    #[test]
    fn dataset_methods_respect_reserved_names_and_field_types() {
        for (field, id) in [
            ("tls.sni", "ja4_deny"),
            ("tcp.ja4t", "domain_deny"),
            ("http.host", "stage0_deny"),
            ("dns.qname", "ip_tag_v4"),
            ("tls.ja4", "stage0_bypass"),
            ("tls.sni", " domain_deny"),
        ] {
            let error = parse_expr(&format!("{field}.inDataSet('{id}')")).unwrap_err();
            assert_eq!(error.kind, ParseErrorKind::InvalidLiteral);
        }
        for field in [
            "tls.sni",
            "tls.etld1",
            "http.host",
            "dns.qname",
            "dns.etld1",
        ] {
            parse_expr(&format!("{field}.inDataSet('domain_deny')")).unwrap();
        }
        for field in ["tls.ja4", "tcp.ja4t"] {
            parse_expr(&format!("{field}.inDataSet('ja4_deny')")).unwrap();
        }
    }
}
