//! Secret candidates from the syntax tree, for the rules in `secrets.rs`.
//!
//! The raw-text rules see what the file spells. Two things they cannot see are added here:
//! - **values as the program builds them**: string escapes decoded (`"\x41KIA…"`), pieces joined
//!   (`"AKIA" + rest`, `[…].join("")`, values split over constants or object properties),
//!   reversed (`s.split("").reverse().join("")`), decoded (`atob`, `Buffer.from(s, "base64")`,
//!   `String.fromCharCode(…)`, `decodeURIComponent`);
//! - **names from the context**: the enclosing object (`twilioConfig.authToken`), the variable a
//!   value falls back from (`process.env.TWILIO_AUTH_TOKEN || "…"`), the array a value sits in,
//!   a class field, a default parameter, a `NAME=value` note in a comment.
//!
//! Each candidate becomes a `name = "value"` line that the same rules scan. Paired rules come on
//! top: a 40-character AWS-shaped secret next to an access key id, a 32-hex Twilio token next to
//! an account SID (same object, array or call, or within a few lines).

use std::sync::LazyLock;

use oxc_ast::ast::{
    Argument, ArrayExpression, ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BindingPatternKind, CallExpression,
    Class, Expression, FormalParameter, LogicalOperator, NewExpression, ObjectExpression, ObjectProperty, ObjectPropertyKind, Program,
    PropertyDefinition, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use regex::Regex;

use crate::LineIndex;
use crate::bindings::Bindings;
use crate::secrets::Candidate;
use crate::tpl::{display, unwrap};

const MIN_LEN: usize = 8;
const MAX_LEN: usize = 8192;
/// Lines between an id and its secret for proximity pairing.
const PAIR_LINES: u32 = 4;

/// `name:` / `name =` in comment text (the value follows). The match ends at the `:`/`=`, so the
/// blank after it stays available as the next name's delimiter: `temporary: password=…` yields
/// both `temporary` and `password`.
static COMMENT_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|[\s,;(*/])([A-Za-z_$][\w.$\-]{0,63})[ \t]*[:=]").unwrap());
static AWS_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}$").unwrap());
static AWS_SECRET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9/+]{40}$").unwrap());
static TWILIO_SID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^AC[0-9a-f]{32}$").unwrap());
static HEX32: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{32}$").unwrap());
/// Anywhere in the file: an AWS access key id or a Twilio account SID (pairing is only tried then).
static ANY_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|AC[0-9a-f]{32}").unwrap());
/// A name that says something a rule can use (credential words, providers, connection strings).
/// A plain literal under any other name adds nothing to what the raw text already shows.
pub(crate) static TELLING_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)key|token|secret|client_?id|app(?:lication)?_?id|pass|pwd|auth|cred|bearer|webhook|dsn|sid|private|signing|session|salt|cert|conn|database|smtp|mongo|redis|postgres|mysql|twilio|stripe|aws|datadog|discord|telegram|slack|github|gitlab|sendgrid|mailgun|openai|anthropic|supabase|firebase|google|azure|algolia|sentry|mapbox|shopify|npm|heroku|dd_api|dd_app").unwrap()
});

/// An evaluated value: a string, a list, or a number. Evaluation is pure and bounded (list and
/// string sizes, depth); anything else is "unknown".
#[derive(Clone, Debug)]
enum V {
    S(String),
    A(Vec<V>),
    N(f64),
}

const MAX_ITEMS: usize = 4096;
const MAX_STR: usize = 1 << 16;

/// Parameter names of the functions and constructors of a file, by key: values passed to them
/// are named after the parameter (`init("…")` with `function init(apiKey)`). Only functions with a
/// telling parameter name are kept (and their simple names, to skip other calls cheaply).
struct FnParams<'b, 's> {
    b: &'b Bindings<'s>,
    out: std::collections::HashMap<String, Vec<String>>,
    names: std::collections::HashSet<String>,
    pending: std::collections::HashMap<u32, (String, String)>,
}

impl FnParams<'_, '_> {
    fn params_of(p: &oxc_ast::ast::FormalParameters) -> Vec<String> {
        p.items.iter().map(|x| x.pattern.get_binding_identifier().map(|b| b.name.to_string()).unwrap_or_default()).collect()
    }
    fn keep(&mut self, key: String, simple: &str, params: Vec<String>) {
        if params.iter().any(|n| TELLING_NAME.is_match(n)) {
            self.names.insert(simple.to_string());
            self.out.insert(key, params);
        }
    }
}

impl<'a> Visit<'a> for FnParams<'_, '_> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (it.id.get_binding_identifier(), &it.init) {
            if matches!(unwrap(init), Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)) {
                self.pending.insert(unwrap(init).span().start, (self.b.cx.binding_key(id), id.name.to_string()));
            }
        }
        walk::walk_variable_declarator(self, it);
    }
    fn visit_function(&mut self, it: &oxc_ast::ast::Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        let key = it.id.as_ref().map(|id| (self.b.cx.binding_key(id), id.name.to_string())).or_else(|| self.pending.remove(&it.span.start));
        if let Some((k, simple)) = key {
            let params = Self::params_of(&it.params);
            self.keep(k, &simple, params);
        }
        walk::walk_function(self, it, flags);
    }
    fn visit_arrow_function_expression(&mut self, it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {
        if let Some((k, simple)) = self.pending.remove(&it.span.start) {
            let params = Self::params_of(&it.params);
            self.keep(k, &simple, params);
        }
        walk::walk_arrow_function_expression(self, it);
    }
    fn visit_class(&mut self, it: &Class<'a>) {
        if let Some(id) = &it.id {
            let key = self.b.cx.binding_key(id);
            for el in &it.body.body {
                if let oxc_ast::ast::ClassElement::MethodDefinition(m) = el {
                    if m.kind == oxc_ast::ast::MethodDefinitionKind::Constructor {
                        let params = Self::params_of(&m.value.params);
                        self.keep(key.clone(), id.name.as_str(), params);
                    }
                }
            }
        }
        walk::walk_class(self, it);
    }
}

pub fn candidates(program: &Program, b: &Bindings, src: &str, lines: &LineIndex) -> Vec<Candidate> {
    let mut fp = FnParams { b, out: std::collections::HashMap::new(), names: std::collections::HashSet::new(), pending: std::collections::HashMap::new() };
    fp.visit_program(program);
    let mut c = Collector {
        b,
        names: Vec::new(),
        class: Vec::new(),
        out: Vec::new(),
        pairing: ANY_ID.is_match(src),
        params: fp.out,
        param_names: fp.names,
        env: std::cell::RefCell::new(Vec::new()),
        budget: std::cell::Cell::new(EVAL_BUDGET),
    };
    c.visit_program(program);
    // `// staging database password: Czs3…`, `# TWILIO_AUTH_TOKEN=…`: unquoted notes.
    for com in &program.comments {
        let (s, e) = (com.span.start as usize, com.span.end as usize);
        let Some(text) = src.get(s..e) else { continue };
        if !text.contains(['=', ':']) || !TELLING_NAME.is_match(text) {
            continue;
        }
        for cap in COMMENT_NAME.captures_iter(text) {
            let (name, end) = (cap.get(1).unwrap().as_str(), cap.get(0).unwrap().end());
            let rest = text[end..].trim_start_matches([' ', '\t']);
            let len = rest.find(|ch: char| ch.is_whitespace() || "\"'`,;()".contains(ch)).unwrap_or(rest.len()).min(256);
            let value = rest[..len].trim_end_matches(['.', '*', '/']);
            if TELLING_NAME.is_match(name) && worth(value) {
                let at = s + end + (text.len() - end - rest.len());
                c.out.push(Candidate { name: name.to_string(), value: value.to_string(), at: at as u32 });
            }
        }
    }
    if c.pairing {
        pair_by_lines(&mut c.out, lines);
    }
    c.out
}

/// AWS secret next to an access key id, Twilio token next to an account SID, within a few lines.
fn pair_by_lines(out: &mut Vec<Candidate>, lines: &LineIndex) {
    let line = |at: u32| lines.locate(at).line;
    let ids: Vec<u32> = out.iter().filter(|c| AWS_ID.is_match(&c.value)).map(|c| line(c.at)).collect();
    let sids: Vec<u32> = out.iter().filter(|c| TWILIO_SID.is_match(&c.value)).map(|c| line(c.at)).collect();
    if ids.is_empty() && sids.is_empty() {
        return;
    }
    let near = |set: &[u32], l: u32| set.iter().any(|&x| x.abs_diff(l) <= PAIR_LINES);
    let mut extra = Vec::new();
    for c in out.iter() {
        let l = line(c.at);
        if aws_secret_shape(&c.value) && near(&ids, l) {
            extra.push(Candidate { name: "aws_secret_access_key".into(), value: c.value.clone(), at: c.at });
        }
        if HEX32.is_match(&c.value) && near(&sids, l) {
            extra.push(Candidate { name: "twilio_auth_token".into(), value: c.value.clone(), at: c.at });
        }
    }
    out.extend(extra);
}

fn aws_secret_shape(v: &str) -> bool {
    AWS_SECRET.is_match(v) && !v.bytes().all(|b| b.is_ascii_hexdigit()) && entropy(v) >= 4.0
}

fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| -(c as f64 / n) * (c as f64 / n).log2()).sum()
}

/// Worth scanning: long enough, and either free of spaces or a key block.
fn plausible(s: &str) -> bool {
    (MIN_LEN..=MAX_LEN).contains(&s.len()) && (!s.contains(char::is_whitespace) || s.contains("-----BEGIN") || AUTH_SCHEME.is_match(s))
}

/// An Authorization header value: a scheme and one credential (`"Bearer " + token`).
static AUTH_SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:bearer|basic|token|bot|jwt|apikey|api-key|key|sso-key|digest)[ \t]+\S+$").unwrap());

/// A value some rule could accept: every credential format has a digit somewhere (random
/// parts), except a credential URL; paths and plain words do not qualify.
fn worth(s: &str) -> bool {
    plausible(s) && (s.bytes().any(|b| b.is_ascii_digit()) || (s.contains("://") && s.contains('@')))
}

struct Collector<'b, 's> {
    b: &'b Bindings<'s>,
    /// Enclosing names, innermost last (`twilioConfig`, `twilioConfig.auth`).
    names: Vec<String>,
    /// Enclosing class names.
    class: Vec<String>,
    out: Vec<Candidate>,
    /// The file has an AWS key id or Twilio SID: try the paired rules.
    pairing: bool,
    /// Parameter names of the file's functions and constructors (those with a telling one).
    params: std::collections::HashMap<String, Vec<String>>,
    /// Their simple names (`init`, `Client`): calls to anything else skip the lookup.
    param_names: std::collections::HashSet<String>,
    /// Callback parameters bound while evaluating `map`/`reduce`/`Array.from` callbacks.
    env: std::cell::RefCell<Vec<(String, V)>>,
    /// Evaluation steps left for this file: callbacks over large arrays cost one step per
    /// element, so a file full of them stays fast.
    budget: std::cell::Cell<u32>,
}

/// Evaluation steps per file (see `Collector::budget`).
const EVAL_BUDGET: u32 = 2_000_000;

impl Collector<'_, '_> {
    fn eval(&self, e: &Expression, depth: u8) -> Option<V> {
        let left = self.budget.get();
        if depth > 24 || left == 0 {
            return None;
        }
        self.budget.set(left - 1);
        let d = depth + 1;
        let v = match unwrap(e) {
            Expression::StringLiteral(s) => V::S(s.value.to_string()),
            Expression::NumericLiteral(n) => V::N(n.value),
            Expression::TemplateLiteral(t) => {
                let mut out = String::new();
                for (i, q) in t.quasis.iter().enumerate() {
                    out.push_str(q.value.cooked.as_ref().unwrap_or(&q.value.raw));
                    if let Some(x) = t.expressions.get(i) {
                        out.push_str(&self.str_of(x, d)?);
                    }
                }
                V::S(out)
            }
            Expression::BinaryExpression(b) => {
                use oxc_ast::ast::BinaryOperator as Op;
                let (l, r) = (self.eval(&b.left, d)?, self.eval(&b.right, d)?);
                match (b.operator, l, r) {
                    (Op::Addition, V::N(a), V::N(b)) => V::N(a + b),
                    (Op::Addition, l, r) => V::S(format!("{}{}", as_str(l)?, as_str(r)?)),
                    (op, l, r) => {
                        let (a, b) = (num(&l)?, num(&r)?);
                        let (i, j) = (to_i32(a), to_i32(b));
                        V::N(match op {
                            Op::Subtraction => a - b,
                            Op::Multiplication => a * b,
                            Op::Division if b != 0.0 => a / b,
                            Op::Remainder if b != 0.0 => a % b,
                            Op::BitwiseXOR => (i ^ j) as f64,
                            Op::BitwiseOR => (i | j) as f64,
                            Op::BitwiseAnd => (i & j) as f64,
                            Op::ShiftLeft => i.wrapping_shl(j as u32 & 31) as f64,
                            Op::ShiftRight => i.wrapping_shr(j as u32 & 31) as f64,
                            Op::ShiftRightZeroFill => (i as u32).wrapping_shr(j as u32 & 31) as f64,
                            _ => return None,
                        })
                    }
                }
            }
            Expression::UnaryExpression(u) => {
                use oxc_ast::ast::UnaryOperator as Op;
                let x = num(&self.eval(&u.argument, d)?)?;
                match u.operator {
                    Op::UnaryNegation => V::N(-x),
                    Op::UnaryPlus => V::N(x),
                    Op::BitwiseNot => V::N(!to_i32(x) as f64),
                    _ => return None,
                }
            }
            Expression::ArrayExpression(arr) => {
                let mut v = Vec::new();
                for el in &arr.elements {
                    match el {
                        ArrayExpressionElement::SpreadElement(sp) => match self.eval(&sp.argument, d)? {
                            V::A(items) => v.extend(items),
                            V::S(s) => v.extend(s.chars().map(|c| V::S(c.to_string()))),
                            V::N(_) => return None,
                        },
                        ArrayExpressionElement::Elision(_) => return None,
                        el => v.push(self.eval(el.as_expression()?, d)?),
                    }
                    if v.len() > MAX_ITEMS {
                        return None;
                    }
                }
                V::A(v)
            }
            Expression::Identifier(id) => {
                if let Some(v) = self.env.borrow().iter().rev().find(|(n, _)| n == id.name.as_str()).map(|(_, v)| v.clone()) {
                    return Some(v);
                }
                V::S(self.b.resolve(unwrap(e)).and_then(|t| t.as_literal())?)
            }
            e @ (Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_)) => {
                // `s.length`, `arr.length`, `arr[i]`, `s[i]` on evaluated values
                match e {
                    Expression::StaticMemberExpression(m) if m.property.name == "length" => match self.eval(&m.object, d)? {
                        V::S(s) => V::N(s.chars().count() as f64),
                        V::A(a) => V::N(a.len() as f64),
                        V::N(_) => return None,
                    },
                    Expression::ComputedMemberExpression(m) if !matches!(unwrap(&m.expression), Expression::StringLiteral(_)) => {
                        let i = num(&self.eval(&m.expression, d)?)? as usize;
                        match self.eval(&m.object, d)? {
                            V::A(a) => a.get(i)?.clone(),
                            V::S(s) => V::S(s.chars().nth(i)?.to_string()),
                            V::N(_) => return None,
                        }
                    }
                    e => V::S(self.b.resolve(e).and_then(|t| t.as_literal())?),
                }
            }
            Expression::CallExpression(c) => self.eval_call(c, d)?,
            Expression::NewExpression(n) => {
                // new TextDecoder().decode(…) is handled as a call; `new Uint8Array([...])` is its bytes
                let name = self.b.path(unwrap(&n.callee)).map(|p| display(&p)).unwrap_or_default();
                match name.as_str() {
                    "Uint8Array" | "Array" => self.eval(n.arguments.first()?.as_expression()?, d)?,
                    "String" => V::S(self.str_of(n.arguments.first()?.as_expression()?, d)?),
                    _ => return None,
                }
            }
            _ => return None,
        };
        match &v {
            V::S(s) if s.len() > MAX_STR => None,
            V::A(a) if a.len() > MAX_ITEMS => None,
            _ => Some(v),
        }
    }

    fn str_of(&self, e: &Expression, depth: u8) -> Option<String> {
        as_str(self.eval(e, depth)?)
    }

    /// Calls a one- or two-parameter callback (`c => c ^ 7`, `function (a, c) { return a + c }`)
    /// with values bound to its parameters. Only an expression body or a single `return`.
    fn call_cb(&self, cb: &Expression, args: &[V], d: u8) -> Option<V> {
        let (params, body): (&oxc_ast::ast::FormalParameters, Option<&Expression>) = match unwrap(cb) {
            Expression::ArrowFunctionExpression(f) => {
                let body = match f.body.statements.as_slice() {
                    [oxc_ast::ast::Statement::ExpressionStatement(s)] if f.expression => Some(&s.expression),
                    [oxc_ast::ast::Statement::ReturnStatement(r)] => r.argument.as_ref(),
                    _ => None,
                };
                (&f.params, body)
            }
            Expression::FunctionExpression(f) => {
                let body = match f.body.as_ref()?.statements.as_slice() {
                    [oxc_ast::ast::Statement::ReturnStatement(r)] => r.argument.as_ref(),
                    _ => None,
                };
                (&f.params, body)
            }
            Expression::Identifier(id) if id.name == "Number" => return Some(V::N(num(args.first()?)?)),
            Expression::Identifier(id) if id.name == "String" => return as_str(args.first()?.clone()).map(V::S),
            _ => return None,
        };
        let body = body?;
        let names: Vec<String> = params.items.iter().map(|p| p.pattern.get_binding_identifier().map(|b| b.name.to_string())).collect::<Option<_>>()?;
        let n = names.len().min(args.len());
        {
            let mut env = self.env.borrow_mut();
            for (name, v) in names.iter().zip(args.iter()).take(n) {
                env.push((name.clone(), v.clone()));
            }
        }
        let r = self.eval(body, d);
        let mut env = self.env.borrow_mut();
        let len = env.len();
        env.truncate(len - n);
        r
    }

    fn eval_call(&self, c: &CallExpression, d: u8) -> Option<V> {
        let arg = |i: usize| c.arguments.get(i).and_then(Argument::as_expression);
        let callee = unwrap(&c.callee);
        let name = self.b.path(callee).map(|p| display(&p)).unwrap_or_default();
        match name.as_str() {
            "atob" | "window.atob" | "self.atob" | "globalThis.atob" => return decode(&self.str_of(arg(0)?, d)?, "base64").map(V::S),
            "decodeURIComponent" | "decodeURI" | "unescape" => return percent_decode(&self.str_of(arg(0)?, d)?).map(V::S),
            "parseInt" | "Number.parseInt" => {
                let s = self.str_of(arg(0)?, d)?;
                let radix = match arg(1) {
                    Some(r) => num(&self.eval(r, d)?)? as u32,
                    None => 10,
                };
                if !(2..=36).contains(&radix) {
                    return None;
                }
                return i64::from_str_radix(s.trim(), radix).ok().map(|v| V::N(v as f64));
            }
            "Number" => return Some(V::N(num(&self.eval(arg(0)?, d)?)?)),
            "String" => return Some(V::S(self.str_of(arg(0)?, d)?)),
            "String.fromCharCode" | "String.fromCodePoint" => {
                let mut out = String::new();
                for a in &c.arguments {
                    let items: Vec<V> = match a {
                        Argument::SpreadElement(sp) => match self.eval(&sp.argument, d)? {
                            V::A(v) => v,
                            _ => return None,
                        },
                        a => vec![self.eval(a.as_expression()?, d)?],
                    };
                    for v in items {
                        out.push(char::from_u32(num(&v)? as u32)?);
                    }
                }
                return Some(V::S(out));
            }
            "Array.from" => {
                let items = match self.eval(arg(0)?, d)? {
                    V::A(v) => v,
                    V::S(s) => s.chars().map(|c| V::S(c.to_string())).collect(),
                    V::N(_) => return None,
                };
                return match arg(1) {
                    Some(cb) => Some(V::A(items.iter().enumerate().map(|(i, x)| self.call_cb(cb, &[x.clone(), V::N(i as f64)], d)).collect::<Option<_>>()?)),
                    None => Some(V::A(items)),
                };
            }
            _ => {}
        }
        let Expression::StaticMemberExpression(m) = callee else { return None };
        let method = m.property.name.as_str();
        // `String.fromCharCode.apply(null, codes)`
        if method == "apply" && self.b.path(&m.object).map(|p| display(&p)).as_deref() == Some("String.fromCharCode") {
            let V::A(items) = self.eval(arg(1)?, d)? else { return None };
            return items.iter().map(|v| char::from_u32(num(v)? as u32)).collect::<Option<String>>().map(V::S);
        }
        // Buffer.from(s, "base64").toString(["utf8"]); new TextDecoder().decode(bytes)
        if method == "toString" {
            if let Expression::CallExpression(inner) = unwrap(&m.object) {
                let inner_name = self.b.path(unwrap(&inner.callee)).map(|p| display(&p)).unwrap_or_default();
                if inner_name == "Buffer.from" {
                    let first = inner.arguments.first()?.as_expression()?;
                    if let Some(V::A(bytes)) = self.eval(first, d) {
                        return bytes_to_string(&bytes).map(V::S);
                    }
                    let s = self.str_of(first, d)?;
                    let enc = match inner.arguments.get(1).and_then(Argument::as_expression) {
                        Some(e) => self.str_of(e, d)?,
                        None => "utf8".into(),
                    };
                    return decode(&s, &enc).map(V::S);
                }
            }
        }
        if method == "decode" && matches!(unwrap(&m.object), Expression::NewExpression(n) if self.b.path(unwrap(&n.callee)).map(|p| display(&p)).as_deref() == Some("TextDecoder")) {
            let V::A(bytes) = self.eval(arg(0)?, d)? else { return None };
            return bytes_to_string(&bytes).map(V::S);
        }
        let recv = self.eval(&m.object, d)?;
        let int_arg = |i: usize| -> Option<Option<i64>> {
            match arg(i) {
                None => Some(None),
                Some(e) => Some(Some(num(&self.eval(e, d)?)? as i64)),
            }
        };
        Some(match (method, recv) {
            ("join", V::A(v)) => {
                let sep = match arg(0) {
                    Some(e) => self.str_of(e, d)?,
                    None => ",".into(),
                };
                V::S(v.into_iter().map(as_str).collect::<Option<Vec<_>>>()?.join(&sep))
            }
            ("reverse", V::A(mut v)) => {
                v.reverse();
                V::A(v)
            }
            ("map", V::A(v)) => V::A(v.iter().enumerate().map(|(i, x)| self.call_cb(arg(0)?, &[x.clone(), V::N(i as f64)], d)).collect::<Option<_>>()?),
            ("reduce", V::A(v)) => {
                let mut acc = match arg(1) {
                    Some(e) => self.eval(e, d)?,
                    None => v.first()?.clone(),
                };
                let skip = usize::from(arg(1).is_none());
                for (i, x) in v.iter().enumerate().skip(skip) {
                    acc = self.call_cb(arg(0)?, &[acc, x.clone(), V::N(i as f64)], d)?;
                }
                acc
            }
            ("slice", V::A(v)) => {
                let (a, b) = (int_arg(0)?, int_arg(1)?);
                let (a, b) = js_range(v.len(), a, b);
                V::A(v[a..b].to_vec())
            }
            ("concat", V::A(mut v)) => {
                for a in &c.arguments {
                    match self.eval(a.as_expression()?, d)? {
                        V::A(more) => v.extend(more),
                        x => v.push(x),
                    }
                }
                V::A(v)
            }
            ("split", V::S(s)) => {
                let sep = self.str_of(arg(0)?, d)?;
                V::A(if sep.is_empty() { s.chars().map(|c| V::S(c.to_string())).collect() } else { s.split(&sep).map(|x| V::S(x.to_string())).collect() })
            }
            ("concat", V::S(s)) => {
                let mut out = s;
                for a in &c.arguments {
                    out.push_str(&self.str_of(a.as_expression()?, d)?);
                }
                V::S(out)
            }
            ("charCodeAt" | "codePointAt", V::S(s)) => V::N(s.chars().nth(int_arg(0)?.unwrap_or(0) as usize)? as u32 as f64),
            ("charAt", V::S(s)) => V::S(s.chars().nth(int_arg(0)?.unwrap_or(0) as usize).map(String::from).unwrap_or_default()),
            ("slice" | "substring", V::S(s)) => {
                let chars: Vec<char> = s.chars().collect();
                let (a, b) = (int_arg(0)?, int_arg(1)?);
                let (a, b) = if method == "slice" {
                    js_range(chars.len(), a, b)
                } else {
                    let clamp = |x: Option<i64>, dflt: usize| x.map_or(dflt, |v| v.clamp(0, chars.len() as i64) as usize);
                    let (a, b) = (clamp(a, 0), clamp(b, chars.len()));
                    (a.min(b), a.max(b))
                };
                V::S(chars[a..b].iter().collect())
            }
            ("substr", V::S(s)) => {
                let chars: Vec<char> = s.chars().collect();
                let start = int_arg(0)?.unwrap_or(0);
                let start = if start < 0 { (chars.len() as i64 + start).max(0) as usize } else { (start as usize).min(chars.len()) };
                let len = int_arg(1)?.map_or(chars.len() - start, |l| (l.max(0) as usize).min(chars.len() - start));
                V::S(chars[start..start + len].iter().collect())
            }
            ("replace" | "replaceAll", V::S(s)) => {
                let to = self.str_of(arg(1)?, d)?;
                match unwrap(arg(0)?) {
                    Expression::RegExpLiteral(r) => {
                        let flags = r.regex.flags.to_string();
                        let re = regex::RegexBuilder::new(r.regex.pattern.text.as_str()).case_insensitive(flags.contains('i')).build().ok()?;
                        let to = to.replace("$&", "${0}");
                        V::S(if flags.contains('g') || method == "replaceAll" { re.replace_all(&s, to.as_str()).into_owned() } else { re.replace(&s, to.as_str()).into_owned() })
                    }
                    e => {
                        let from = self.str_of(e, d)?;
                        V::S(if method == "replaceAll" { s.replace(&from, &to) } else { s.replacen(&from, &to, 1) })
                    }
                }
            }
            // `hex.match(/../g)`: the matches of a global regex
            ("match", V::S(s)) => {
                let Expression::RegExpLiteral(r) = unwrap(arg(0)?) else { return None };
                if !r.regex.flags.to_string().contains('g') {
                    return None;
                }
                let re = regex::Regex::new(r.regex.pattern.text.as_str()).ok()?;
                V::A(re.find_iter(&s).take(MAX_ITEMS + 1).map(|m| V::S(m.as_str().to_string())).collect())
            }
            ("toUpperCase", V::S(s)) => V::S(s.to_uppercase()),
            ("toLowerCase", V::S(s)) => V::S(s.to_lowercase()),
            ("trim" | "toString" | "valueOf", V::S(s)) => V::S(if method == "trim" { s.trim().to_string() } else { s }),
            ("toString", V::N(n)) => {
                let radix = int_arg(0)?.unwrap_or(10) as u32;
                if n.fract() != 0.0 || !(2..=36).contains(&radix) || n < 0.0 {
                    return None;
                }
                V::S(to_radix(n as u64, radix))
            }
            _ => return None,
        })
    }

    /// A value site: `scope.key = <e>` (`key` alone when there is no scope).
    fn site(&mut self, scope: &str, key: &str, e: &Expression) {
        // `process.env.X || "…"`, `import.meta.env.X ?? "…"`: the variable's name says what it is.
        if let Expression::LogicalExpression(l) = unwrap(e) {
            if matches!(l.operator, LogicalOperator::Or | LogicalOperator::Coalesce) {
                if !cheap(&l.right) {
                    return;
                }
                if let Some(env) = self.b.path(unwrap(&l.left)).map(|p| display(&p)) {
                    if let Some(var) = env.rsplit_once(".env.").map(|(_, v)| v.to_string()) {
                        self.push("", &var, &l.right);
                    }
                }
                self.push(scope, key, &l.right);
                return;
            }
        }
        self.push(scope, key, e);
    }

    fn push(&mut self, scope: &str, key: &str, e: &Expression) {
        if !cheap(e) {
            return;
        }
        let telling = TELLING_NAME.is_match(key) || (!scope.is_empty() && TELLING_NAME.is_match(scope));
        let joined = || if scope.is_empty() { key.to_string() } else { format!("{scope}.{key}") };
        // A literal written plainly is already in the raw text: only its context name is new.
        let plain = match unwrap(e) {
            Expression::StringLiteral(s) => s.raw.as_ref().is_none_or(|r| !r.contains('\\')),
            Expression::Identifier(_) | Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => true,
            _ => false,
        };
        let name = &joined();
        if plain && !telling {
            // still a pairing partner: an AWS-secret or Twilio-token shape near an id
            if let (true, Expression::StringLiteral(l)) = (self.pairing, unwrap(e)) {
                let v = l.value.as_str();
                if aws_secret_shape(v) || HEX32.is_match(v) {
                    self.out.push(Candidate { name: name.to_string(), value: v.to_string(), at: e.span().start });
                }
            }
            return;
        }
        if let Some(V::S(s)) = self.eval(e, 0) {
            if worth(&s) {
                self.out.push(Candidate { name: name.to_string(), value: s, at: e.span().start });
            }
        }
    }

    /// Paired rules inside one container (object, array, call arguments).
    fn pair(&mut self, vals: Vec<(String, u32)>) {
        if !self.pairing {
            return;
        }
        let aws = vals.iter().any(|(v, _)| AWS_ID.is_match(v));
        let twilio = vals.iter().any(|(v, _)| TWILIO_SID.is_match(v));
        for (v, at) in vals {
            if aws && aws_secret_shape(&v) {
                self.out.push(Candidate { name: "aws_secret_access_key".into(), value: v.clone(), at });
            }
            if twilio && HEX32.is_match(&v) {
                self.out.push(Candidate { name: "twilio_auth_token".into(), value: v, at });
            }
        }
    }

    fn values_of<'x>(&self, exprs: impl Iterator<Item = &'x Expression<'x>>) -> Vec<(String, u32)> {
        if !self.pairing {
            return Vec::new();
        }
        exprs.filter_map(|e| match self.eval(e, 0) {
            Some(V::S(s)) => Some((s, e.span().start)),
            _ => None,
        })
        .collect()
    }

    fn current(&self) -> String {
        self.names.last().cloned().unwrap_or_default()
    }
}

/// Can this expression evaluate to a string worth a candidate? Syntax only, no allocation:
/// literals, templates, `+`, and calls of the decoders and string methods `eval` knows.
fn cheap(e: &Expression) -> bool {
    match unwrap(e) {
        Expression::StringLiteral(s) => s.value.len() >= MIN_LEN,
        Expression::TemplateLiteral(_) | Expression::BinaryExpression(_) => true,
        Expression::Identifier(_) | Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => true,
        Expression::CallExpression(c) => match unwrap(&c.callee) {
            Expression::Identifier(id) => matches!(id.name.as_str(), "atob" | "decodeURIComponent" | "decodeURI" | "unescape" | "String"),
            Expression::StaticMemberExpression(m) => matches!(
                m.property.name.as_str(),
                "join" | "toString" | "concat" | "trim" | "valueOf" | "fromCharCode" | "fromCodePoint" | "atob" | "apply" | "decode"
                    | "replace" | "replaceAll" | "slice" | "substring" | "substr" | "reduce" | "toUpperCase" | "toLowerCase" | "map"
            ),
            _ => false,
        },
        _ => false,
    }
}

/// Values with nested values whose names extend this one.
fn container(e: &Expression) -> bool {
    matches!(unwrap(e), Expression::ObjectExpression(_) | Expression::ArrayExpression(_))
}

/// Parts of a nested container's name that are kept: the innermost ones.
const NAME_PARTS: usize = 4;

/// The name of a container nested under `scope`: `scope.key`, keeping the innermost
/// `NAME_PARTS` parts (`a.b.c.d` + `e` → `b.c.d.e`). Every enclosing container's name is held
/// while its contents are visited, so whole paths would cost memory quadratic in the nesting
/// depth (100 000 nested objects: 20 GB); the innermost parts are the ones that describe a value.
fn nested_name(scope: &str, key: &str) -> String {
    if scope.is_empty() {
        return key.to_string();
    }
    let tail = scope.rmatch_indices('.').nth(NAME_PARTS - 2).map_or(scope, |(i, _)| &scope[i + 1..]);
    format!("{tail}.{key}")
}

fn as_str(v: V) -> Option<String> {
    match v {
        V::S(s) => Some(s),
        V::N(n) if n.fract() == 0.0 && n.abs() < 1e15 => Some(format!("{}", n as i64)),
        V::N(n) => Some(n.to_string()),
        V::A(v) => Some(v.into_iter().map(as_str).collect::<Option<Vec<_>>>()?.join(",")),
    }
}

/// `apiKeys` → `apiKey`, `TOKENS` → `TOKEN`, `secrets` → `secret`: the element of a collection
/// named for a credential is named for one credential.
fn singular(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if ["tokens", "secrets", "keys", "passwords", "passwds", "pwds"].iter().any(|p| lower.ends_with(p)) {
        name[..name.len() - 1].to_string()
    } else {
        name.to_string()
    }
}

/// JavaScript ToNumber for the values the evaluator produces.
fn num(v: &V) -> Option<f64> {
    match v {
        V::N(n) => Some(*n),
        V::S(s) if s.trim().is_empty() => Some(0.0),
        V::S(s) => s.trim().parse::<f64>().ok(),
        V::A(_) => None,
    }
}

/// JavaScript ToInt32.
fn to_i32(x: f64) -> i32 {
    if !x.is_finite() {
        return 0;
    }
    (x.trunc() as i64 as u64 as u32) as i32
}

/// `Array.prototype.slice` / `String.prototype.slice` bounds (negative = from the end).
fn js_range(len: usize, a: Option<i64>, b: Option<i64>) -> (usize, usize) {
    let fix = |x: i64| if x < 0 { (len as i64 + x).max(0) as usize } else { (x as usize).min(len) };
    let a = a.map_or(0, fix);
    let b = b.map_or(len, fix);
    (a, b.max(a))
}

fn to_radix(mut n: u64, radix: u32) -> String {
    if n == 0 {
        return "0".into();
    }
    let mut out = Vec::new();
    while n > 0 {
        out.push(std::char::from_digit((n % radix as u64) as u32, radix).unwrap_or('0'));
        n /= radix as u64;
    }
    out.iter().rev().collect()
}

/// Bytes (numbers 0–255) as UTF-8 text.
fn bytes_to_string(v: &[V]) -> Option<String> {
    let bytes: Vec<u8> = v.iter().map(|x| num(x).filter(|n| (0.0..=255.0).contains(n)).map(|n| n as u8)).collect::<Option<_>>()?;
    String::from_utf8(bytes).ok()
}

fn decode(s: &str, enc: &str) -> Option<String> {
    use base64::Engine;
    let bytes = match enc.to_ascii_lowercase().as_str() {
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s.trim().trim_end_matches('=')))
            .ok()?,
        "base64url" => base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim().trim_end_matches('=')).ok()?,
        "hex" => (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()?,
        "utf8" | "utf-8" | "ascii" | "latin1" | "binary" => s.as_bytes().to_vec(),
        _ => return None,
    };
    String::from_utf8(bytes).ok().filter(|t| !t.chars().any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t'))
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() + 1 {
            if let Some(v) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

impl<'a> Visit<'a> for Collector<'_, '_> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (it.id.get_binding_identifier(), &it.init) {
            self.site("", &id.name, init);
            if container(init) {
                self.names.push(id.name.to_string());
                walk::walk_variable_declarator(self, it);
                self.names.pop();
                return;
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        // `document.cookie = "session=…; path=/"`: the cookie's name names its value
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if m.property.name == "cookie" {
                if let Some(V::S(c)) = self.eval(&it.right, 0) {
                    if let Some((k, v)) = c.split(';').next().and_then(|kv| kv.split_once('=')) {
                        let (k, v) = (k.trim().to_string(), v.trim().to_string());
                        if worth(&v) {
                            self.out.push(Candidate { name: k, value: v, at: it.right.span().start });
                        }
                    }
                }
            }
        }
        let wanted = cheap(&it.right) || container(&it.right) || matches!(unwrap(&it.right), Expression::LogicalExpression(_));
        let name = if !wanted {
            None
        } else {
            match &it.left {
                AssignmentTarget::AssignmentTargetIdentifier(id) => Some(id.name.to_string()),
                AssignmentTarget::StaticMemberExpression(m) => self.b.cx.member_path(m).map(|p| display(&p)),
                _ => None,
            }
        };
        match name {
            Some(n) => {
                self.site("", &n, &it.right);
                if container(&it.right) {
                    self.names.push(n);
                    walk::walk_assignment_expression(self, it);
                    self.names.pop();
                    return;
                }
                walk::walk_assignment_expression(self, it);
            }
            None => walk::walk_assignment_expression(self, it),
        }
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        let vals = self.values_of(it.properties.iter().filter_map(|p| match p {
            ObjectPropertyKind::ObjectProperty(p) => Some(&p.value),
            _ => None,
        }));
        self.pair(vals);
        walk::walk_object_expression(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        let key = if it.computed { None } else { it.key.static_name() };
        match key {
            Some(k) => {
                let scope = self.names.last().cloned().unwrap_or_default();
                self.site(&scope, &k, &it.value);
                if container(&it.value) {
                    self.names.push(nested_name(&scope, &k));
                    walk::walk_object_property(self, it);
                    self.names.pop();
                    return;
                }
                walk::walk_object_property(self, it);
            }
            None => walk::walk_object_property(self, it),
        }
    }

    fn visit_array_expression(&mut self, it: &ArrayExpression<'a>) {
        // a collection's name describes each element: `tokens` → `token`, `API_KEYS` → `API_KEY`
        let name = singular(&self.current());
        let elems: Vec<&Expression> = it.elements.iter().filter_map(|e| e.as_expression()).collect();
        let pem = elems.iter().any(|e| matches!(unwrap(e), Expression::StringLiteral(s) if s.value.contains("-----BEGIN")));
        let vals = if pem || self.pairing {
            elems.iter().filter_map(|e| match self.eval(e, 0) {
                Some(V::S(s)) => Some((s, e.span().start)),
                _ => None,
            }).collect()
        } else {
            Vec::new()
        };
        // A key block split over array elements (one line each).
        if pem && vals.len() >= 2 {
            let joined = vals.iter().map(|(v, _)| v.as_str()).collect::<Vec<_>>().join("\n");
            if joined.len() <= MAX_LEN {
                self.out.push(Candidate { name: name.clone(), value: joined, at: it.span.start });
            }
        }
        for el in &elems {
            self.push("", &name, el);
        }
        self.pair(vals);
        walk::walk_array_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let vals = self.values_of(it.arguments.iter().filter_map(|a| a.as_expression()));
        self.pair(vals);
        let a0 = it.arguments.first().and_then(|a| a.as_expression());
        let a1 = it.arguments.get(1).and_then(|a| a.as_expression());
        match unwrap(&it.callee) {
            // `xhr.setRequestHeader("X-Api-Key", v)`, `headers.set("Authorization", v)`,
            // `localStorage.setItem("token", v)`, `Cookies.set("session", v)`: the first argument
            // names the second.
            Expression::StaticMemberExpression(m)
                if matches!(m.property.name.as_str(), "setRequestHeader" | "setHeader" | "set" | "append" | "header" | "setItem") =>
            {
                if let (Some(Expression::StringLiteral(n)), Some(v)) = (a0.map(unwrap), a1) {
                    let name = n.value.to_string();
                    self.push("", &name, v);
                }
            }
            // values passed to a local function or constructor are named after its parameters
            callee => {
                // `_defineProperty(this, "clientId", "…")` (class fields as Babel and TypeScript
                // compile them, minified to `(0,l.A)(e,"clientId","…")`): a target, then a name
                // and its value.
                if let [Some(target), Some(Expression::StringLiteral(n)), Some(v)] =
                    [0, 1, 2].map(|i| it.arguments.get(i).and_then(|a| a.as_expression()).map(unwrap))
                {
                    let target = matches!(target, Expression::Identifier(_) | Expression::ThisExpression(_) | Expression::StaticMemberExpression(_));
                    if target && it.arguments.len() == 3 {
                        self.push("", n.value.as_str(), v);
                    }
                }
                let simple = match callee {
                    Expression::Identifier(id) => id.name.as_str(),
                    Expression::StaticMemberExpression(m) => m.property.name.as_str(),
                    _ => "",
                };
                let names = if self.param_names.contains(simple) {
                    self.b.path(callee).and_then(|k| self.params.get(&k).or_else(|| self.params.get(&self.b.canonical(&k))).cloned())
                } else {
                    None
                };
                if let Some(names) = names {
                    for (i, a) in it.arguments.iter().enumerate() {
                        if let (Some(e), Some(n)) = (a.as_expression(), names.get(i).filter(|n| !n.is_empty())) {
                            self.push("", n, e);
                        }
                    }
                }
            }
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let vals = self.values_of(it.arguments.iter().filter_map(|a| a.as_expression()));
        self.pair(vals);
        let simple = match unwrap(&it.callee) {
            Expression::Identifier(id) => id.name.as_str(),
            _ => "",
        };
        let names = if self.param_names.contains(simple) { self.b.path(unwrap(&it.callee)).and_then(|k| self.params.get(&k).cloned()) } else { None };
        if let Some(names) = names {
            for (i, a) in it.arguments.iter().enumerate() {
                if let (Some(e), Some(n)) = (a.as_expression(), names.get(i).filter(|n| !n.is_empty())) {
                    self.push("", n, e);
                }
            }
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        self.class.push(it.id.as_ref().map(|i| i.name.to_string()).unwrap_or_default());
        walk::walk_class(self, it);
        self.class.pop();
    }

    fn visit_property_definition(&mut self, it: &PropertyDefinition<'a>) {
        if let (false, Some(k), Some(v)) = (it.computed, it.key.static_name(), &it.value) {
            let class = self.class.last().cloned().unwrap_or_default();
            self.site(&class, &k, v);
        }
        walk::walk_property_definition(self, it);
    }

    fn visit_formal_parameter(&mut self, it: &FormalParameter<'a>) {
        if let BindingPatternKind::AssignmentPattern(a) = &it.pattern.kind {
            if let Some(id) = a.left.get_binding_identifier() {
                self.site("", &id.name, &a.right);
            }
        }
        walk::walk_formal_parameter(self, it);
    }
}

#[cfg(test)]
mod tests {
    use super::nested_name;

    #[test]
    fn nested_names_keep_the_innermost_parts() {
        assert_eq!(nested_name("", "stripe"), "stripe");
        assert_eq!(nested_name("config.stripe", "keys"), "config.stripe.keys");
        assert_eq!(nested_name("a.b.c", "d"), "a.b.c.d");
        assert_eq!(nested_name("a.b.c.d", "e"), "b.c.d.e");
        // bounded however deep the nesting goes
        let mut name = String::new();
        for _ in 0..10_000 {
            name = nested_name(&name, "a");
        }
        assert_eq!(name, "a.a.a.a");
    }
}
