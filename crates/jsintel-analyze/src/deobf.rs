//! javascript-obfuscator string arrays, decoded statically.
//!
//! The obfuscator moves the string literals of a file into one array, encodes them (base64 with
//! its own alphabet, optionally RC4 with a key given at each call), rotates the array by an amount
//! only a checksum reveals, and replaces every literal with a call such as `dec(0x1f5)`, made
//! through aliases (`var a = dec`) and wrapper functions. URLs, credentials and the strings that
//! identify libraries then sit encoded in the array.
//!
//! This pass recognises the three parts by structure — the array (a function returning it, or a
//! variable), the decoder (`function dec(i, k) { i = i - 0x1f4; … }`) and the rotation
//! (`(function (arr, target) { … while (…) { try { if (checksum === target) break; …
//! arr.push(arr.shift()) } … } })(arrayFn, 0xa8866)`) — decodes the array natively, and finds the
//! rotation the way the code does: it evaluates the checksum after each rotation until it equals
//! the target. The checksum is a sum of `parseInt` over decoded strings, so it only matches when
//! both the decoding and the rotation are right; anything this pass does not understand makes it
//! give up, never produce wrong strings. Older releases rotate by a fixed count instead
//! (`while (--n) arr.push(arr.shift())`), which is taken as is.
//!
//! The result is the file with each call replaced by its string literal, and a map from offsets
//! in that text back to the original.
//!
//! Dean Edwards' packer (`eval(function(p,a,c,k,e,d){…}('payload',62,123,'w1|w2|…'.split('|'),0,{}))`)
//! is unpacked the same way: its payload refers to words of the list by base-`a` numbers, which
//! are replaced back, and the `eval(…)` call becomes the code it would run. So does an `eval` or
//! `Function` constructor called on a string this pass can compute (`eval(atob("…"))`,
//! `new Function(unescape("…"))()`) when the result parses as JavaScript.

use std::collections::HashMap;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    BindingPatternKind, Expression, Function, FunctionBody, Statement, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

/// The obfuscator's base64 alphabet (lower case first).
const ALPHABET: &[u8; 65] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=";
const MAX_STRINGS: usize = 100_000;
/// Wrapper chains (`w2 → w1 → dec`) deeper than this are not followed.
const MAX_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Encoding {
    None,
    Base64,
    /// base64, then RC4 with the call's key; `utf8_first` says whether the bytes are decoded as
    /// UTF-8 before (true) or after (false) RC4. Which one holds is settled by the checksum.
    Rc4 { utf8_first: bool },
}

struct Decoder {
    array: String,
    offset: f64,
    encoding: Encoding,
}

/// An expression kept for later evaluation (wrapper bodies, checksums), independent of the
/// syntax tree's lifetime.
#[derive(Clone, Debug)]
enum Ir {
    Num(f64),
    Str(String),
    Var(String),
    Neg(Box<Ir>),
    Bin(BinaryOperator, Box<Ir>, Box<Ir>),
    Call(String, Vec<Ir>),
    ParseInt(Box<Ir>),
}

fn ir(e: &Expression) -> Option<Ir> {
    Some(match e.without_parentheses() {
        Expression::NumericLiteral(n) => Ir::Num(n.value),
        Expression::StringLiteral(s) => Ir::Str(s.value.to_string()),
        Expression::Identifier(i) => Ir::Var(i.name.to_string()),
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::UnaryNegation => Ir::Neg(Box::new(ir(&u.argument)?)),
            UnaryOperator::UnaryPlus => ir(&u.argument)?,
            _ => return None,
        },
        Expression::BinaryExpression(b) => match b.operator {
            BinaryOperator::Addition | BinaryOperator::Subtraction | BinaryOperator::Multiplication | BinaryOperator::Division | BinaryOperator::Remainder => {
                Ir::Bin(b.operator, Box::new(ir(&b.left)?), Box::new(ir(&b.right)?))
            }
            _ => return None,
        },
        Expression::CallExpression(c) => {
            let callee = ident(&c.callee)?.to_string();
            let args: Option<Vec<Ir>> = c.arguments.iter().map(|a| a.as_expression().and_then(ir)).collect();
            let mut args = args?;
            if callee == "parseInt" {
                Ir::ParseInt(Box::new(args.drain(..).next()?))
            } else {
                Ir::Call(callee, args)
            }
        }
        _ => return None,
    })
}

/// A wrapper `function w(a, b, c) { return dec(c - 0x1d, a); }`: its parameters and the call it
/// makes.
struct Wrapper {
    params: Vec<String>,
    callee: String,
    args: Vec<Ir>,
}

/// The rewritten text and the way back to the original's offsets.
pub struct Rewrite {
    pub text: String,
    /// (original start, original end, rewritten start, rewritten end), ascending, disjoint.
    edits: Vec<(u32, u32, u32, u32)>,
    /// Strings in the array, and calls replaced.
    pub strings: usize,
    pub calls: usize,
    /// What was undone, for the diagnostic.
    pub what: &'static str,
}

impl Rewrite {
    /// An offset in the rewritten text → the original offset (inside a replaced literal: the
    /// start of the call it replaced).
    pub fn to_original(&self, at: u32) -> u32 {
        let i = self.edits.partition_point(|e| e.2 <= at);
        match i.checked_sub(1).map(|k| self.edits[k]) {
            None => at,
            Some((os, oe, _, ne)) => {
                if at < ne {
                    os
                } else {
                    at - ne + oe
                }
            }
        }
    }
}

/// A cheap test before parsing: the rotation moves items from the front to the back
/// (`a['push'](a['shift']())`), and the obfuscator writes numbers in hexadecimal.
fn candidate(src: &str) -> bool {
    (src.contains("shift']()") || src.contains("shift\"]()") || src.contains(".shift())"))
        && src.contains("0x")
        && (src.contains("parseInt") || src.contains("while(--") || src.contains("while (--"))
}

fn ident<'b>(e: &'b Expression) -> Option<&'b str> {
    match e.without_parentheses() {
        Expression::Identifier(i) => Some(i.name.as_str()),
        _ => None,
    }
}

fn binding_name<'b>(k: &'b BindingPatternKind) -> Option<&'b str> {
    match k {
        BindingPatternKind::BindingIdentifier(b) => Some(b.name.as_str()),
        _ => None,
    }
}

fn params(f: &Function) -> Vec<String> {
    f.params.items.iter().filter_map(|p| binding_name(&p.pattern.kind).map(str::to_string)).collect()
}

#[derive(Clone, Debug)]
enum Val {
    N(f64),
    S(String),
}

/// Evaluates `e`: numbers and strings from literals, variables (`env`), `+ - * / %`, unary
/// minus, `parseInt`, and calls answered by `call` (decoders, wrappers). `None` where the
/// JavaScript would throw or the value is unknown.
fn ev(e: &Ir, env: &dyn Fn(&str) -> Option<Val>, call: &mut dyn FnMut(&str, Vec<Val>) -> Option<Val>) -> Option<Val> {
    Some(match e {
        Ir::Num(n) => Val::N(*n),
        Ir::Str(s) => Val::S(s.clone()),
        Ir::Var(v) => env(v)?,
        Ir::Neg(x) => match ev(x, env, call)? {
            Val::N(n) => Val::N(-n),
            Val::S(s) => Val::N(-parse_number(&s)),
        },
        Ir::Bin(op, l, r) => {
            let (l, r) = (ev(l, env, call)?, ev(r, env, call)?);
            match (op, l, r) {
                (BinaryOperator::Addition, Val::S(x), y) => Val::S(x + &text(&y)),
                (BinaryOperator::Addition, x, Val::S(y)) => Val::S(text(&x) + &y),
                (op, x, y) => {
                    let (x, y) = (number(&x), number(&y));
                    Val::N(match op {
                        BinaryOperator::Addition => x + y,
                        BinaryOperator::Subtraction => x - y,
                        BinaryOperator::Multiplication => x * y,
                        BinaryOperator::Division => x / y,
                        BinaryOperator::Remainder => x % y,
                        _ => return None,
                    })
                }
            }
        }
        Ir::ParseInt(x) => Val::N(parse_int(&text(&ev(x, env, call)?))),
        Ir::Call(name, args) => {
            let args: Option<Vec<Val>> = args.iter().map(|a| ev(a, env, call)).collect();
            call(name, args?)?
        }
    })
}

fn number(v: &Val) -> f64 {
    match v {
        Val::N(n) => *n,
        Val::S(s) => parse_number(s),
    }
}

/// `Number(s)` for the decimal and hexadecimal integers indexes are written with.
fn parse_number(s: &str) -> f64 {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).map_or(f64::NAN, |v| v as f64);
    }
    t.parse::<f64>().unwrap_or(if t.is_empty() { 0.0 } else { f64::NAN })
}

fn text(v: &Val) -> String {
    match v {
        Val::S(s) => s.clone(),
        Val::N(n) if n.fract() == 0.0 && n.abs() < 1e21 => format!("{}", *n as i64),
        Val::N(n) => format!("{n}"),
    }
}

/// A constant number: literals, unary minus/plus, and arithmetic over them.
fn const_num(e: &Expression) -> Option<f64> {
    match ev(&ir(e)?, &|_| None, &mut |_, _| None)? {
        Val::N(n) => Some(n),
        Val::S(_) => None,
    }
}

/// JavaScript `parseInt(s)` (radix 10, or 16 after `0x`): leading whitespace, a sign, then the
/// longest run of digits; NaN when there is none.
fn parse_int(s: &str) -> f64 {
    let t = s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let (radix, t) = if t.len() >= 2 && (t.starts_with("0x") || t.starts_with("0X")) { (16, &t[2..]) } else { (10, t) };
    let mut v = 0f64;
    let mut any = false;
    for c in t.chars() {
        let Some(d) = c.to_digit(radix) else { break };
        v = v * radix as f64 + d as f64;
        any = true;
    }
    if !any {
        f64::NAN
    } else if neg {
        -v
    } else {
        v
    }
}

/// The obfuscator's base64 decoder, as written in its output (the classic `atob` loop, with `=`
/// as the 65th symbol), returning bytes.
fn base64_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut bc, mut bs) = (0u32, 0u32);
    for ch in s.chars() {
        let Some(idx) = ALPHABET.iter().position(|&a| a as char == ch) else { continue };
        let idx = idx as u32;
        bs = if bc % 4 != 0 { bs.wrapping_mul(64).wrapping_add(idx) } else { idx };
        let emit = bc % 4 != 0;
        bc += 1;
        if emit {
            let shift = ((-2i64 * bc as i64) & 6) as u32;
            out.push((bs >> shift) as u8);
        }
    }
    out
}

/// RC4 over a sequence of code units (bytes or UTF-16 units), with the key's UTF-16 units.
fn rc4(data: &[u16], key: &str) -> Vec<u16> {
    let key: Vec<u16> = key.encode_utf16().collect();
    if key.is_empty() {
        return data.to_vec();
    }
    let mut s: Vec<u32> = (0..256).collect();
    let mut j = 0u32;
    for i in 0..256usize {
        j = (j + s[i] + key[i % key.len()] as u32) % 256;
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0usize, 0u32);
    data.iter()
        .map(|&c| {
            i = (i + 1) % 256;
            j = (j + s[i]) % 256;
            s.swap(i, j as usize);
            c ^ (s[((s[i] + s[j as usize]) % 256) as usize] as u16)
        })
        .collect()
}

/// One array entry decoded; `None` where the JavaScript would throw (invalid UTF-8 in
/// `decodeURIComponent`, a missing key).
fn decode(raw: &str, enc: Encoding, key: Option<&str>) -> Option<String> {
    match enc {
        Encoding::None => Some(raw.to_string()),
        Encoding::Base64 => String::from_utf8(base64_bytes(raw)).ok(),
        Encoding::Rc4 { utf8_first } => {
            let key = key?;
            let bytes = base64_bytes(raw);
            if utf8_first {
                let text = String::from_utf8(bytes).ok()?;
                let units: Vec<u16> = text.encode_utf16().collect();
                String::from_utf16(&rc4(&units, key)).ok()
            } else {
                let units: Vec<u16> = bytes.iter().map(|&b| b as u16).collect();
                let out: Vec<u8> = rc4(&units, key).into_iter().map(|u| u as u8).collect();
                String::from_utf8(out).ok()
            }
        }
    }
}

/// The structure found in one file.
#[derive(Default)]
struct Found {
    /// array function or variable name → its strings (as written, before rotation)
    arrays: HashMap<String, Vec<String>>,
    decoders: HashMap<String, Decoder>,
    /// alias → name it stands for (`var a = dec`)
    aliases: HashMap<String, String>,
    wrappers: HashMap<String, Wrapper>,
    /// array name → how it is rotated
    rotations: Vec<(String, Rotation)>,
}

enum Rotation {
    Checksum { target: f64, expr: Ir },
    /// A fixed count, and the span of the function that rotates (checked for push/shift).
    Count(f64, (u32, u32)),
}

fn string_array(e: &Expression) -> Option<Vec<String>> {
    let Expression::ArrayExpression(a) = e.without_parentheses() else { return None };
    if a.elements.is_empty() || a.elements.len() > MAX_STRINGS {
        return None;
    }
    a.elements
        .iter()
        .map(|el| match el.as_expression() {
            Some(Expression::StringLiteral(s)) => Some(s.value.to_string()),
            _ => None,
        })
        .collect()
}

/// `function F() { var X = ["…", …]; F = function () { return X; }; return F(); }`
fn array_function(f: &Function) -> Option<Vec<String>> {
    if !f.params.items.is_empty() {
        return None;
    }
    let body = f.body.as_ref()?;
    let Some(Statement::VariableDeclaration(v)) = body.statements.first() else { return None };
    let d = v.declarations.first()?;
    string_array(d.init.as_ref()?)
}

/// Every name referenced in a subtree.
struct Names<'s>(&'s mut Vec<String>);

impl<'a> Visit<'a> for Names<'_> {
    fn visit_identifier_reference(&mut self, it: &oxc_ast::ast::IdentifierReference<'a>) {
        self.0.push(it.name.to_string());
    }
}

/// `function D(i, k) { i = i - 0x1f4; var a = F(); … }` (or `… var s = X[i]; …`).
fn decoder(f: &Function, src: &str, arrays: &HashMap<String, Vec<String>>) -> Option<Decoder> {
    let ps = params(f);
    let first_param = ps.first()?;
    let body: &FunctionBody = f.body.as_ref()?;
    let Some(Statement::ExpressionStatement(es)) = body.statements.first() else { return None };
    let Expression::AssignmentExpression(asg) = es.expression.without_parentheses() else { return None };
    let oxc_ast::ast::AssignmentTarget::AssignmentTargetIdentifier(t) = &asg.left else { return None };
    if t.name.as_str() != first_param {
        return None;
    }
    let Expression::BinaryExpression(b) = asg.right.without_parentheses() else { return None };
    if ident(&b.left) != Some(first_param.as_str()) {
        return None;
    }
    let k = const_num(&b.right)?;
    let offset = match b.operator {
        BinaryOperator::Subtraction => k,
        BinaryOperator::Addition => -k,
        _ => return None,
    };
    let mut names = Vec::new();
    Names(&mut names).visit_function_body(body);
    let array = names.into_iter().find(|n| arrays.contains_key(n))?;
    let text = src.get(f.span.start as usize..f.span.end as usize).unwrap_or("");
    let alphabet = std::str::from_utf8(ALPHABET).unwrap_or("");
    let encoding = if !text.contains(alphabet) {
        Encoding::None
    } else if text.contains("0x100") || text.contains("256") {
        Encoding::Rc4 { utf8_first: true }
    } else {
        Encoding::Base64
    };
    Some(Decoder { array, offset, encoding })
}

/// `function w(a, b) { return dec(b - 0x1d, a); }`
fn wrapper(f: &Function) -> Option<Wrapper> {
    let body = f.body.as_ref()?;
    let [Statement::ReturnStatement(r)] = body.statements.as_slice() else { return None };
    let Expression::CallExpression(c) = r.argument.as_ref()?.without_parentheses() else { return None };
    let callee = ident(&c.callee)?.to_string();
    let args: Option<Vec<Ir>> = c.arguments.iter().map(|a| a.as_expression().and_then(ir)).collect();
    Some(Wrapper { params: params(f), callee, args: args? })
}

/// The checksum of a rotation function body: the initialiser that calls `parseInt`.
fn checksum(stmts: &[Statement]) -> Option<Ir> {
    for s in stmts {
        let found = match s {
            Statement::VariableDeclaration(v) => v.declarations.iter().find_map(|d| {
                let init = d.init.as_ref()?;
                let mut names = Vec::new();
                Names(&mut names).visit_expression(init);
                if names.iter().any(|n| n == "parseInt") { ir(init) } else { None }
            }),
            Statement::WhileStatement(w) => checksum(std::slice::from_ref(&w.body)),
            Statement::ForStatement(w) => checksum(std::slice::from_ref(&w.body)),
            Statement::BlockStatement(b) => checksum(&b.body),
            Statement::TryStatement(t) => checksum(&t.block.body),
            _ => None,
        };
        if found.is_some() {
            return found;
        }
    }
    None
}

impl<'a> Visit<'a> for Found {
    fn visit_function(&mut self, it: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        if let Some(id) = &it.id {
            if let Some(strings) = array_function(it) {
                self.arrays.insert(id.name.to_string(), strings);
            }
        }
        walk::walk_function(self, it, flags);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(name), Some(init)) = (binding_name(&it.id.kind), it.init.as_ref()) {
            if let Some(strings) = string_array(init) {
                if strings.len() >= 3 {
                    self.arrays.insert(name.to_string(), strings);
                }
            } else if let Some(target) = ident(init) {
                self.aliases.insert(name.to_string(), target.to_string());
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_call_expression(&mut self, it: &oxc_ast::ast::CallExpression<'a>) {
        // `(function (arr, target) { … })(F, 0xa8866)`
        if let (Expression::FunctionExpression(f), [a0, a1]) = (it.callee.without_parentheses(), it.arguments.as_slice()) {
            if let (Some(arr), Some(n), Some(body)) = (a0.as_expression().and_then(ident), a1.as_expression().and_then(const_num), f.body.as_ref()) {
                let rot = match checksum(&body.statements) {
                    Some(expr) => Rotation::Checksum { target: n, expr },
                    None => Rotation::Count(n, (f.span.start, f.span.end)),
                };
                self.rotations.push((arr.to_string(), rot));
            }
        }
        walk::walk_call_expression(self, it);
    }
}

/// Decoders and wrappers need the arrays first: a second walk.
struct Functions<'f> {
    src: &'f str,
    found: &'f mut Found,
}

impl<'a> Visit<'a> for Functions<'_> {
    fn visit_function(&mut self, it: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        if let Some(id) = &it.id {
            self.register(id.name.as_str(), it);
        }
        walk::walk_function(self, it, flags);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(name), Some(Expression::FunctionExpression(f))) = (binding_name(&it.id.kind), it.init.as_ref().map(|e| e.without_parentheses())) {
            self.register(name, f);
        }
        walk::walk_variable_declarator(self, it);
    }
}

impl Functions<'_> {
    fn register(&mut self, name: &str, f: &Function) {
        if let Some(d) = decoder(f, self.src, &self.found.arrays) {
            self.found.decoders.insert(name.to_string(), d);
        } else if let Some(w) = wrapper(f) {
            self.found.wrappers.insert(name.to_string(), w);
        }
    }
}

/// Decodes array entries for one decoder after rotation, with a cache.
struct Table<'t> {
    strings: &'t [String],
    decoder: &'t Decoder,
    cache: HashMap<(usize, Option<String>), Option<String>>,
}

impl Table<'_> {
    fn get(&mut self, index: f64, key: Option<&str>) -> Option<String> {
        let i = index - self.decoder.offset;
        if i.fract() != 0.0 || i < 0.0 || i as usize >= self.strings.len() {
            return None;
        }
        let i = i as usize;
        let k = (i, key.map(str::to_string));
        if let Some(v) = self.cache.get(&k) {
            return v.clone();
        }
        let v = decode(&self.strings[i], self.decoder.encoding, key);
        self.cache.insert(k, v.clone());
        v
    }
}

/// Follows aliases to a decoder or wrapper name.
fn resolve<'n>(found: &'n Found, name: &'n str) -> &'n str {
    let mut n = name;
    for _ in 0..MAX_DEPTH {
        match found.aliases.get(n) {
            Some(t) if t != n => n = t.as_str(),
            _ => break,
        }
    }
    n
}

/// The string a call `callee(args…)` produces, through aliases and wrappers, using `tables`
/// (decoder name → its table); `None` when unknown.
fn call_value(found: &Found, tables: &mut HashMap<String, Table>, callee: &str, args: Vec<Val>, depth: usize) -> Option<Val> {
    if depth > MAX_DEPTH {
        return None;
    }
    let name = resolve(found, callee);
    if let Some(table) = tables.get_mut(name) {
        let index = number(args.first()?);
        let key = match args.get(1) {
            Some(Val::S(s)) => Some(s.as_str()),
            _ => None,
        };
        return table.get(index, key).map(Val::S);
    }
    let w = found.wrappers.get(name)?;
    let env = |n: &str| w.params.iter().position(|p| p == n).map(|i| args.get(i).cloned().unwrap_or(Val::N(f64::NAN)));
    let inner: Option<Vec<Val>> = w.args.iter().map(|a| ev(a, &env, &mut |_, _| None)).collect();
    call_value(found, tables, &w.callee, inner?, depth + 1)
}

/// Every call that a decoder (or a wrapper of one) answers, with its span.
struct Calls<'f, 't> {
    src: &'f str,
    found: &'f Found,
    tables: &'f mut HashMap<String, Table<'t>>,
    edits: Vec<(u32, u32, String)>,
}

impl Calls<'_, '_> {
    /// The string a decoder call produces, if `c` is one.
    fn value(&mut self, c: &oxc_ast::ast::CallExpression) -> Option<String> {
        let callee = ident(&c.callee)?;
        let name = resolve(self.found, callee);
        if !self.tables.contains_key(name) && !self.found.wrappers.contains_key(name) {
            return None;
        }
        let args: Option<Vec<Val>> = c.arguments.iter().map(|a| a.as_expression().and_then(const_val)).collect();
        match call_value(self.found, self.tables, callee, args?, 0)? {
            Val::S(v) => Some(v),
            Val::N(_) => None,
        }
    }
}

impl<'a> Visit<'a> for Calls<'_, '_> {
    fn visit_call_expression(&mut self, it: &oxc_ast::ast::CallExpression<'a>) {
        if let Some(v) = self.value(it) {
            self.edits.push((it.span.start, it.span.end, js_string(&v)));
            return;
        }
        walk::walk_call_expression(self, it);
    }

    /// `{[dec(0x1a1)]: v}` becomes `{"Authorization": v}`: a static key, as written before.
    fn visit_object_property(&mut self, it: &oxc_ast::ast::ObjectProperty<'a>) {
        if it.computed {
            if let Some(Expression::CallExpression(c)) = it.key.as_expression().map(|e| e.without_parentheses()) {
                let close = self.src.get(c.span.end as usize..it.value.span().start as usize).and_then(|t| t.find(']'));
                if let (Some(v), Some(close)) = (self.value(c), close) {
                    if self.src.get(it.span.start as usize..c.span.start as usize).is_some_and(|t| t.trim() == "[") {
                        self.edits.push((it.span.start, c.span.end + close as u32 + 1, js_string(&v)));
                        self.visit_expression(&it.value);
                        return;
                    }
                }
            }
        }
        walk::walk_object_property(self, it);
    }
}

/// A constant argument: a number or a string.
fn const_val(e: &Expression) -> Option<Val> {
    ev(&ir(e)?, &|_| None, &mut |_, _| None)
}

/// The packer's number for a word: digits, then lower-case letters (10–35), then `A`… (36–61).
fn packer_index(token: &str, radix: u32) -> Option<usize> {
    let mut n: usize = 0;
    for c in token.chars() {
        let d = match c {
            '0'..='9' => c as u32 - '0' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 10,
            'A'..='Z' => c as u32 - 29,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        n = n.checked_mul(radix as usize)?.checked_add(d as usize)?;
    }
    Some(n)
}

/// Replaces every word of `payload` that numbers a non-empty word of `words` (base `radix`).
fn packer_expand(payload: &str, radix: u32, words: &[&str]) -> String {
    let mut out = String::with_capacity(payload.len() * 2);
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if !word.is_empty() {
            match packer_index(word, radix).and_then(|i| words.get(i)).filter(|w| !w.is_empty()) {
                Some(w) => out.push_str(w),
                None => out.push_str(word),
            }
            word.clear();
        }
    };
    for c in payload.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

/// Finds `eval(function(p,a,c,k,e,…){…}('payload', a, c, 'words'.split('|'), …))` statements.
struct Packed {
    found: Vec<(u32, u32, String)>,
}

impl<'a> Visit<'a> for Packed {
    fn visit_expression_statement(&mut self, it: &oxc_ast::ast::ExpressionStatement<'a>) {
        if let Expression::CallExpression(ev) = it.expression.without_parentheses() {
            if ident(&ev.callee) == Some("eval") && ev.arguments.len() == 1 {
                if let Some(Expression::CallExpression(inner)) = ev.arguments[0].as_expression().map(|e| e.without_parentheses()) {
                    if let (Expression::FunctionExpression(f), Some(args)) = (inner.callee.without_parentheses(), unpack_args(inner)) {
                        let ps = params(f);
                        if ps.len() >= 5 && ps[..5] == ["p", "a", "c", "k", "e"] {
                            let (payload, radix, words) = args;
                            let words: Vec<&str> = words.split('|').collect();
                            if (2..=62).contains(&radix) {
                                self.found.push((ev.span.start, ev.span.end, packer_expand(&payload, radix, &words)));
                                return;
                            }
                        }
                    }
                }
            }
        }
        walk::walk_expression_statement(self, it);
    }
}

/// (payload, radix, words) of the packer's call: a string, a number, a count, `'…'.split('|')`.
fn unpack_args(c: &oxc_ast::ast::CallExpression) -> Option<(String, u32, String)> {
    let a: Vec<&Expression> = c.arguments.iter().map(|a| a.as_expression()).collect::<Option<_>>()?;
    let Expression::StringLiteral(payload) = a.first()?.without_parentheses() else { return None };
    let radix = const_num(a.get(1)?)?;
    let Expression::CallExpression(split) = a.get(3)?.without_parentheses() else { return None };
    let Expression::StaticMemberExpression(m) = split.callee.without_parentheses() else { return None };
    let Expression::StringLiteral(words) = m.object.without_parentheses() else { return None };
    if m.property.name != "split" || radix.fract() != 0.0 || radix < 2.0 {
        return None;
    }
    Some((payload.value.to_string(), radix as u32, words.value.to_string()))
}

fn unpack(src: &str, source_type: SourceType) -> Option<Rewrite> {
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, src, source_type).parse();
    if parsed.panicked {
        return None;
    }
    let mut p = Packed { found: Vec::new() };
    p.visit_program(&parsed.program);
    if p.found.is_empty() {
        return None;
    }
    let mut text = String::with_capacity(src.len() * 2);
    let mut map = Vec::new();
    let mut last = 0usize;
    for (s, e, code) in p.found {
        let (s, e) = (s as usize, e as usize);
        if s < last {
            continue;
        }
        text.push_str(&src[last..s]);
        let ns = text.len() as u32;
        // its own statements, kept apart from the code around them
        text.push_str(";\n");
        text.push_str(&code);
        text.push_str("\n;");
        map.push((s as u32, e as u32, ns, text.len() as u32));
        last = e;
    }
    text.push_str(&src[last..]);
    Some(Rewrite { text, calls: map.len(), edits: map, strings: 0, what: "packer" })
}

/// Percent-decoding as `decodeURIComponent` (UTF-8, strict) or `unescape` (`%XX` as Latin-1 and
/// `%uXXXX`) does it.
fn percent_decode(s: &str, unescape: bool) -> Option<String> {
    let b = s.as_bytes();
    let (mut out, mut units) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && unescape && b.get(i + 1) == Some(&b'u') {
            let u = u16::from_str_radix(s.get(i + 2..i + 6)?, 16).ok()?;
            units.push(u);
            i += 6;
        } else if b[i] == b'%' {
            let v = u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?;
            if unescape { units.push(v as u16) } else { out.push(v) }
            i += 3;
        } else {
            let ch = s[i..].chars().next()?;
            if unescape {
                let mut buf = [0u16; 2];
                units.extend_from_slice(ch.encode_utf16(&mut buf));
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            i += ch.len_utf8();
        }
    }
    if unescape { String::from_utf16(&units).ok() } else { String::from_utf8(out).ok() }
}

/// A string this pass can compute without running code: literals, template literals without
/// expressions, `+`, `atob`, `decodeURIComponent`, `unescape`, `String.fromCharCode(…)`.
fn code_string(e: &Expression) -> Option<String> {
    use base64::Engine;
    match e.without_parentheses() {
        Expression::StringLiteral(s) => Some(s.value.to_string()),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => Some(t.quasis.iter().filter_map(|q| q.value.cooked.as_ref().map(|c| c.to_string())).collect()),
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => Some(code_string(&b.left)? + &code_string(&b.right)?),
        Expression::CallExpression(c) => {
            let arg = |i: usize| c.arguments.get(i).and_then(|a| a.as_expression());
            match c.callee.without_parentheses() {
                Expression::Identifier(id) => match id.name.as_str() {
                    "atob" => {
                        let t: String = code_string(arg(0)?)?.chars().filter(|c| !c.is_whitespace()).collect();
                        let bytes = base64::engine::general_purpose::STANDARD.decode(&t).or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t.trim_end_matches('='))).ok()?;
                        Some(bytes.into_iter().map(char::from).collect())
                    }
                    "decodeURIComponent" | "decodeURI" => percent_decode(&code_string(arg(0)?)?, false),
                    "unescape" => percent_decode(&code_string(arg(0)?)?, true),
                    _ => None,
                },
                Expression::StaticMemberExpression(m) if m.property.name == "fromCharCode" && ident(&m.object) == Some("String") => c
                    .arguments
                    .iter()
                    .map(|a| a.as_expression().and_then(const_num).and_then(|n| char::from_u32(n as u32)))
                    .collect(),
                _ => None,
            }
        }
        _ => None,
    }
}

/// `eval(code)`, `Function(…, body)()` and `new Function(…, body)()` statements whose code is a
/// computable string that parses as JavaScript.
struct Evals<'s> {
    source_type: SourceType,
    found: Vec<(u32, u32, String)>,
    _src: &'s str,
}

impl Evals<'_> {
    fn parses(&self, code: &str) -> bool {
        let alloc = Allocator::default();
        let p = Parser::new(&alloc, code, self.source_type).parse();
        !p.panicked && p.errors.is_empty()
    }

    /// The code an expression statement's call runs, if it is an eval of a constant.
    fn code(&self, e: &Expression) -> Option<String> {
        let Expression::CallExpression(c) = e.without_parentheses() else { return None };
        let code = match c.callee.without_parentheses() {
            Expression::Identifier(id) if id.name == "eval" && c.arguments.len() == 1 => code_string(c.arguments[0].as_expression()?)?,
            // Function(…, body)() / new Function(…, body)()
            Expression::CallExpression(f) if ident(&f.callee) == Some("Function") => code_string(f.arguments.last()?.as_expression()?)?,
            Expression::NewExpression(f) if ident(&f.callee) == Some("Function") => code_string(f.arguments.last()?.as_expression()?)?,
            _ => return None,
        };
        (code.len() >= 16 && self.parses(&code)).then_some(code)
    }
}

impl<'a> Visit<'a> for Evals<'_> {
    fn visit_expression_statement(&mut self, it: &oxc_ast::ast::ExpressionStatement<'a>) {
        if let Some(code) = self.code(&it.expression) {
            self.found.push((it.expression.span().start, it.expression.span().end, code));
            return;
        }
        walk::walk_expression_statement(self, it);
    }
}

fn inline_evals(src: &str, source_type: SourceType) -> Option<Rewrite> {
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, src, source_type).parse();
    if parsed.panicked {
        return None;
    }
    let mut v = Evals { source_type, found: Vec::new(), _src: src };
    v.visit_program(&parsed.program);
    if v.found.is_empty() {
        return None;
    }
    let mut text = String::with_capacity(src.len() * 2);
    let mut map = Vec::new();
    let mut last = 0usize;
    for (s, e, code) in v.found {
        let (s, e) = (s as usize, e as usize);
        if s < last {
            continue;
        }
        text.push_str(&src[last..s]);
        let ns = text.len() as u32;
        text.push_str(";\n");
        text.push_str(&code);
        text.push_str("\n;");
        map.push((s as u32, e as u32, ns, text.len() as u32));
        last = e;
    }
    text.push_str(&src[last..]);
    Some(Rewrite { text, calls: map.len(), edits: map, strings: 0, what: "eval" })
}

/// A JavaScript string literal for `s`.
fn js_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Decode the string arrays of `src`; `None` when there is none or it cannot be decoded with
/// certainty.
pub fn rewrite(src: &str, source_type: SourceType) -> Option<Rewrite> {
    if src.contains("function(p,a,c,k,e,") {
        if let Some(rw) = unpack(src, source_type) {
            return Some(rw);
        }
    }
    if src.contains("eval") || src.contains("Function") {
        if let Some(rw) = inline_evals(src, source_type) {
            return Some(rw);
        }
    }
    if !candidate(src) {
        return None;
    }
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, src, source_type).parse();
    if parsed.panicked {
        return None;
    }
    let program = &parsed.program;
    let mut found = Found::default();
    found.visit_program(program);
    if found.arrays.is_empty() || found.rotations.is_empty() {
        return None;
    }
    Functions { src, found: &mut found }.visit_program(program);
    if found.decoders.is_empty() {
        return None;
    }
    // Rotate each array that a decoder reads, until its checksum holds.
    let mut rotated: HashMap<String, Vec<String>> = HashMap::new();
    let mut encodings: HashMap<String, Encoding> = HashMap::new();
    for (arr, rot) in &found.rotations {
        let Some(strings) = found.arrays.get(arr) else { continue };
        let Some((dname, dec)) = found.decoders.iter().find(|(_, d)| &d.array == arr) else { continue };
        let mut strings = strings.clone();
        match rot {
            Rotation::Count(n, (a, b)) => {
                let body = src.get(*a as usize..*b as usize).unwrap_or("");
                if !(body.contains("push") && body.contains("shift")) {
                    continue;
                }
                if n.fract() != 0.0 || *n < 0.0 {
                    return None;
                }
                let k = (*n as usize) % strings.len();
                strings.rotate_left(k);
                encodings.insert(dname.clone(), dec.encoding);
            }
            Rotation::Checksum { target, expr } => {
                let variants: Vec<Encoding> = match dec.encoding {
                    Encoding::Rc4 { .. } => vec![Encoding::Rc4 { utf8_first: true }, Encoding::Rc4 { utf8_first: false }],
                    e => vec![e],
                };
                let mut ok = None;
                'variants: for enc in variants {
                    let mut s = strings.clone();
                    let d = Decoder { array: dec.array.clone(), offset: dec.offset, encoding: enc };
                    for _ in 0..s.len() {
                        let mut tables: HashMap<String, Table> = HashMap::new();
                        tables.insert(dname.clone(), Table { strings: &s, decoder: &d, cache: HashMap::new() });
                        let v = ev(expr, &|_| None, &mut |name, args| call_value(&found, &mut tables, name, args, 0));
                        if matches!(v, Some(Val::N(x)) if x == *target) {
                            ok = Some((s, enc));
                            break 'variants;
                        }
                        drop(tables);
                        s.rotate_left(1);
                    }
                }
                let (s, enc) = ok?;
                strings = s;
                encodings.insert(dname.clone(), enc);
            }
        }
        rotated.insert(arr.clone(), strings);
    }
    if rotated.is_empty() {
        return None;
    }
    let decoders: Vec<(String, Decoder)> = found
        .decoders
        .iter()
        .filter(|(n, d)| rotated.contains_key(&d.array) && encodings.contains_key(*n))
        .map(|(n, d)| (n.clone(), Decoder { array: d.array.clone(), offset: d.offset, encoding: encodings[n] }))
        .collect();
    // Only decoders whose rotation was verified answer calls.
    let mut tables: HashMap<String, Table> = decoders
        .iter()
        .map(|(n, d)| (n.clone(), Table { strings: &rotated[&d.array], decoder: d, cache: HashMap::new() }))
        .collect();
    let mut calls = Calls { src, found: &found, tables: &mut tables, edits: Vec::new() };
    calls.visit_program(program);
    let mut edits = calls.edits;
    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|e| e.0);
    let mut text = String::with_capacity(src.len());
    let mut map = Vec::with_capacity(edits.len());
    let mut last = 0usize;
    for (s, e, v) in edits {
        let (s, e) = (s as usize, e as usize);
        if s < last {
            continue;
        }
        text.push_str(&src[last..s]);
        let ns = text.len() as u32;
        text.push_str(&v);
        map.push((s as u32, e as u32, ns, text.len() as u32));
        last = e;
    }
    text.push_str(&src[last..]);
    let strings = rotated.values().map(Vec::len).sum();
    Some(Rewrite { text, calls: map.len(), edits: map, strings, what: "string-array" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_int_matches_javascript() {
        assert_eq!(parse_int("123abc"), 123.0);
        assert_eq!(parse_int("  -42"), -42.0);
        assert_eq!(parse_int("0x1f"), 31.0);
        assert!(parse_int("abc").is_nan());
        assert!(parse_int("").is_nan());
    }

    #[test]
    fn base64_alphabet_is_lower_case_first() {
        // "hello" in the obfuscator's alphabet (standard base64 "aGVsbG8" with cases swapped)
        assert_eq!(String::from_utf8(base64_bytes("AgvSBg8")).unwrap(), "hello");
    }

    #[test]
    fn packer_words_are_restored() {
        // Dean Edwards' packer, radix 62: `0` → words[0], `a` → words[10], `A` → words[36]
        assert_eq!(packer_index("A", 62), Some(36));
        assert_eq!(packer_index("10", 62), Some(62));
        let words: Vec<&str> = "fetch||api|users".split('|').collect();
        assert_eq!(packer_expand("0('/2/3');1", 62, &words), "fetch('/api/users');1");
        let src = "eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\\\w+'};c=1};while(c--){if(k[c]){p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c])}}return p}('0(\\'/2/3\\');',62,4,'fetch||api|users'.split('|'),0,{}))\n";
        let rw = rewrite(src, SourceType::unambiguous()).expect("unpacked");
        assert!(rw.text.contains("fetch('/api/users');"), "{}", rw.text);
    }

    #[test]
    fn offsets_map_back() {
        let rw = Rewrite { text: String::new(), edits: vec![(10, 20, 10, 15), (30, 35, 25, 40)], strings: 0, calls: 2, what: "test" };
        assert_eq!(rw.to_original(5), 5);
        assert_eq!(rw.to_original(12), 10);
        assert_eq!(rw.to_original(15), 20);
        assert_eq!(rw.to_original(26), 30);
        assert_eq!(rw.to_original(41), 36);
    }
}
