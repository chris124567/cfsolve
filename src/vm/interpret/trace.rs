//! Specialize frequently repeated, straight-line handler paths. Instructions in a
//! trace refer to earlier results by index. A failed type, branch or index guard
//! abandons the trace and leaves the regular_register interpreter to handle the instruction.
//!
//! Each trace belongs to one opcode in one loaded program. Recording follows the
//! handler's actual slot plan, unrolling bounded loops and guarding the choices
//! made from concrete operands. Register-dependent branches produce separate
//! output paths. Nothing is reused between programs, even for the same script.

use std::cell::{Ref, RefCell};
use std::rc::Rc;

use oxc::syntax::operator::{BinaryOperator, UnaryOperator};

use super::{Invocation, Run, explore, semantics};
use crate::js;
use crate::vm::output::{Constant, Effect, Exit, Path, Term};
use crate::vm::value::{JsString, Value};
use crate::vm::{HashMap, convert};

mod record;

type Table<'a> = Rc<RefCell<Vec<Value<'a>>>>;

#[derive(Default)]
pub(crate) struct Traces<'a>(RefCell<HashMap<u8, Cache<'a>>>);

#[derive(Default)]
struct Cache<'a> {
    traces: Vec<Trace<'a>>,
    attempts: usize,
    misses: usize,
}

/// Slot 0 is the operand PC, slot 1 the dispatch key. Each subsequent
/// slot belongs to the operation at index `slot - 2`.
type Id = usize;

enum Op<'a> {
    Position(Id),
    Tag(Id, i32),
    ValidInteger(Id),
    Const(f64),
    Byte(Id),
    Math(BinaryOperator, Id, Id),
    Unary(UnaryOperator, Id),
    Test(BinaryOperator, Id, Id, bool),
    Truth(Id, bool),
    Register(Id),
    Destination(Id),
    Table(Table<'a>, Id),
}

struct Trace<'a> {
    order: Vec<Id>,
    ops: Vec<Op<'a>>,
    values: Vec<f64>,
    paths: Vec<Output>,
}

#[derive(Default)]
struct Output {
    conditions: Vec<(Expr, bool)>,
    effects: Vec<Action>,
    exit: Option<(Id, Id)>,
}

enum Action {
    Property(Box<[Expr; 3]>),
    SetCell(Id, Expr),
    Record(Id, Vec<Id>, Vec<Id>),
    Set(Id, Expr),
    Let(usize, Expr),
    Throw(Expr),
}

#[derive(Clone)]
enum Expr {
    Chars(Vec<Id>),
    Constant(Term),
    Number(Id),
    Register(Id),
    Cell(Id),
    String(Id),
    Get(Box<Expr>, Box<Expr>),
    Binary(BinaryOperator, Box<Expr>, Box<Expr>),
    Unary(UnaryOperator, Box<Expr>),
    Call(Box<Expr>, Option<Box<Expr>>, Vec<Expr>),
}

impl Expr {
    fn term(&self, trace: &Trace<'_>) -> Option<Term> {
        let term = |e: &Expr| Some(Box::new(e.term(trace)?));
        let string = |text: String| {
            // These names change the receiver and require the full interpreter.
            (!matches!(text.as_str(), "call" | "apply"))
                .then_some(Term::Const(Constant::String(text)))
        };
        Some(match self {
            Self::String(id) => string(trace.string(*id)?.text()?)?,
            Self::Chars(ids) => {
                let mut text = String::with_capacity(ids.len());
                for &id in ids {
                    let entry = trace.string(id)?;
                    let [unit] = entry.units() else { return None };
                    text.push(char::from_u32(u32::from(*unit))?);
                }
                string(text)?
            }
            Self::Constant(x) => x.clone(),
            Self::Number(i) => Term::Const(Constant::Number(trace.values[*i])),
            Self::Register(i) => Term::Reg(trace.values[*i] as u8),
            Self::Cell(i) => Term::Cell(convert::position(trace.values[*i])?),
            Self::Get(a, b) => Term::Get(term(a)?, term(b)?),
            Self::Binary(op, a, b) => Term::Binary(*op, term(a)?, term(b)?),
            Self::Unary(op, a) => Term::Unary(*op, term(a)?),
            Self::Call(callee, this, args) => Term::Call {
                callee: term(callee)?,
                this: match this {
                    Some(e) => Some(term(e)?),
                    None => None,
                },
                arguments: args.iter().map(|a| a.term(trace)).collect::<Option<_>>()?,
            },
        })
    }
}

fn unary(op: UnaryOperator, x: f64) -> f64 {
    match op {
        UnaryOperator::BitwiseNot => js::bit_not(x),
        UnaryOperator::UnaryNegation => -x,
        UnaryOperator::UnaryPlus => x,
        _ => unreachable!(),
    }
}

fn truth(x: f64) -> bool {
    x != 0.0 && !x.is_nan()
}

fn regular_register(invocation: &Invocation<'_, '_>, x: f64) -> Option<u8> {
    let reg = convert::byte(x)?;
    let layout = invocation.session.layout;
    (reg != layout.pc
        && reg != layout.key
        && reg != layout.cells
        && reg != layout.program
        && !invocation.session.initial.iter().any(|(r, _)| *r == reg))
    .then_some(reg)
}

impl Op<'_> {
    fn inputs(&self) -> [Option<Id>; 2] {
        match *self {
            Op::Const(_) => [None, None],
            Op::Math(_, a, b) | Op::Test(_, a, b, _) => [Some(a), Some(b)],
            Op::Position(i)
            | Op::ValidInteger(i)
            | Op::Byte(i)
            | Op::Tag(i, _)
            | Op::Unary(_, i)
            | Op::Truth(i, _)
            | Op::Register(i)
            | Op::Destination(i)
            | Op::Table(_, i) => [Some(i), None],
        }
    }
}

impl Expr {
    fn roots(&self, out: &mut Vec<Id>) {
        match self {
            Expr::Chars(ids) => out.extend(ids),
            Expr::Number(i) | Expr::Register(i) | Expr::Cell(i) | Expr::String(i) => out.push(*i),
            Expr::Get(l, r) | Expr::Binary(_, l, r) => {
                l.roots(out);
                r.roots(out)
            }
            Expr::Unary(_, a) => a.roots(out),
            Expr::Call(c, t, args) => {
                c.roots(out);
                if let Some(receiver) = t {
                    receiver.roots(out);
                }
                for argument in args {
                    argument.roots(out);
                }
            }
            Expr::Constant(_) => {}
        }
    }
}

impl Trace<'_> {
    fn string(&self, id: Id) -> Option<Ref<'_, JsString>> {
        let Op::Table(table, index) = &self.ops[id - 2] else {
            return None;
        };
        Ref::filter_map(table.borrow(), |entries| {
            match entries.get(self.values[*index] as usize)? {
                Value::String(text) => Some(text),
                _ => None,
            }
        })
        .ok()
    }

    /// Arithmetic on constants and dead intermediates need no replay. Evaluate
    /// cheap branch guards first so a mismatch avoids unrelated loops.
    fn schedule(&mut self) {
        let mut cost = vec![0usize; self.values.len()];
        cost[0] = 1;
        cost[1] = 1;
        let mut guards = Vec::new();
        for (n, op) in self.ops.iter().enumerate() {
            let i = n + 2;
            let mut inputs = 0usize;
            for input in op.inputs().into_iter().flatten() {
                inputs = inputs.saturating_add(cost[input]);
            }
            // Pure operations and branch decisions on constants never change.
            if inputs == 0
                && matches!(
                    op,
                    Op::Const(_) | Op::Math(..) | Op::Unary(..) | Op::Test(..) | Op::Truth(..)
                )
            {
                continue;
            }
            cost[i] = inputs.saturating_add(1);
            if !matches!(op, Op::Math(..) | Op::Unary(..)) {
                guards.push((inputs, i));
            }
        }
        guards.sort_unstable();
        let mut roots: Vec<_> = guards.into_iter().map(|(_, i)| i).collect();
        for p in &self.paths {
            for (e, _) in &p.conditions {
                e.roots(&mut roots);
            }
            for action in &p.effects {
                match action {
                    Action::Property(values) => {
                        for v in values.iter() {
                            v.roots(&mut roots)
                        }
                    }
                    Action::Record(id, nums, key) => {
                        roots.push(*id);
                        roots.extend(nums);
                        roots.extend(key);
                    }
                    Action::SetCell(id, e) | Action::Set(id, e) => {
                        roots.push(*id);
                        e.roots(&mut roots)
                    }
                    Action::Let(_, e) | Action::Throw(e) => e.roots(&mut roots),
                }
            }
            if let Some((a, b)) = p.exit {
                roots.extend([a, b]);
            }
        }
        let mut stack = Vec::new();
        for root in roots {
            stack.push((root, false));
            while let Some((i, ready)) = stack.pop() {
                if i < 2 || cost[i] == 0 {
                    continue;
                }
                if ready {
                    cost[i] = 0;
                    self.order.push(i);
                } else {
                    stack.push((i, true));
                    for dep in self.ops[i - 2].inputs().into_iter().flatten() {
                        stack.push((dep, false))
                    }
                }
            }
        }
    }

    fn run(&mut self, invocation: &Invocation<'_, '_>) -> Option<Vec<Path>> {
        let v = &mut self.values;
        v[0] = invocation.pc as f64;
        v[1] = invocation.key as f64;
        for &i in &self.order {
            v[i] = match self.ops[i - 2] {
                Op::Tag(a, x) if js::int32(v[a]) != x => return None,
                Op::Test(op, a, b, expected) if js::compare(op, v[a], v[b])? != expected => {
                    return None;
                }
                Op::Truth(a, expected) if truth(v[a]) != expected => return None,
                Op::Tag(..) | Op::Test(..) | Op::Truth(..) => 0.0,
                Op::Position(i) => convert::position(v[i])? as f64,
                Op::ValidInteger(a) => {
                    let x = v[a];
                    if x != js::int32(x) as f64 || x.to_bits() == (-0.0f64).to_bits() {
                        return None;
                    }
                    x
                }
                Op::Const(c) => c,
                Op::Byte(a) => *invocation.program.get(convert::index(v[a])?)? as f64,
                Op::Math(BinaryOperator::Exponential, a, b) => semantics::exponentiate(v[a], v[b]),
                Op::Math(op, a, b) => js::arithmetic(op, v[a], v[b])?,
                Op::Unary(op, a) => unary(op, v[a]),
                Op::Register(a) => regular_register(invocation, v[a])? as f64,
                Op::Destination(a) => {
                    let r = convert::byte(v[a])?;
                    if r == invocation.session.layout.pc || r == invocation.session.layout.key {
                        return None;
                    }
                    r as f64
                }
                Op::Table(ref table, index) => {
                    if !matches!(
                        table.borrow().get(convert::index(v[index])?),
                        Some(Value::String(_))
                    ) {
                        return None;
                    }
                    0.0
                }
            };
        }
        self.materialize(invocation)
    }

    fn materialize(&self, invocation: &Invocation<'_, '_>) -> Option<Vec<Path>> {
        let mut paths = Vec::with_capacity(self.paths.len());
        for p in &self.paths {
            let exit = match p.exit {
                Some((pc, key)) => Exit::Next {
                    pc: convert::position(self.values[pc])?,
                    key: convert::byte(self.values[key])?,
                },
                None => Exit::Throw,
            };
            let mut effects = Vec::with_capacity(p.effects.len());
            for action in &p.effects {
                effects.push(match action {
                    Action::Property(values) => Effect::SetProperty {
                        object: Box::new(values[0].term(self)?),
                        key: Box::new(values[1].term(self)?),
                        value: Box::new(values[2].term(self)?),
                    },
                    Action::Record(id, nums, key) => {
                        let number = |i: &Id| Value::Number(self.values[*i]);
                        let mut record = vec![Value::Program];
                        record.extend(nums.iter().map(number));
                        record.push(Value::array(key.iter().map(number).collect()));
                        let decoder = invocation.session.string_decoder.as_ref()?;
                        let run =
                            Run::new(invocation.session, invocation.program, Vec::new(), None);
                        let text = decoder.decrypt(&run, &Value::array(record))?;
                        Effect::Set(self.values[*id] as u8, text.expr())
                    }
                    Action::SetCell(i, e) => {
                        Effect::SetCell(convert::position(self.values[*i])?, e.term(self)?)
                    }
                    Action::Set(i, e) => Effect::Set(self.values[*i] as u8, e.term(self)?),
                    Action::Let(i, e) => Effect::Let(*i, e.term(self)?),
                    Action::Throw(e) => Effect::Throw(e.term(self)?),
                });
            }
            let mut conditions = Vec::with_capacity(p.conditions.len());
            for (expr, decision) in &p.conditions {
                conditions.push((expr.term(self)?, *decision));
            }
            paths.push(Path {
                conditions,
                effects,
                exit,
            });
        }
        Some(paths)
    }
}

impl<'a> Traces<'a> {
    pub(crate) fn paths(&self, invocation: &Invocation<'_, 'a>, opcode: u8) -> Option<Vec<Path>> {
        let mut caches = self.0.borrow_mut();
        let cache = caches.entry(opcode).or_default();
        for (index, trace) in cache.traces.iter_mut().enumerate() {
            if let Some(paths) = trace.run(invocation) {
                cache.traces.swap(0, index);
                return Some(paths);
            }
        }
        // Limit recording work for uncommon shapes and large switches.
        // Both successful and failed attempts are local to this load.
        cache.misses += 1;
        if cache.misses < 3
            || cache.attempts >= 60
            || cache.traces.len() >= 30
            || (cache.attempts >= 5 && cache.traces.is_empty())
            || (cache.misses > 16 && !cache.misses.is_multiple_of(16))
        {
            return None;
        }
        cache.attempts += 1;
        let mut trace = Self::record(invocation)?;
        let paths = trace.run(invocation)?;
        // Validate each new specialization against the ordinary interpreter.
        // NaN is unequal even to itself. Such results stay on the ordinary path.
        let reference = explore::explore(invocation)?;
        if !reference.taken.iter().map(|way| &way.path).eq(&paths) {
            return None;
        }
        cache.traces.push(trace);
        Some(paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::vm::session::{Layout, Session};

    #[test]
    fn replay_reads_new_operands_and_guards_the_branch() {
        let parsed = ParsedScript::parse(
            "test",
            "function f(m) {
                var n = m.bytes[m.r.i];
                if ((n ^ m.r.l) < 16) return;
            }",
        )
        .expect("test script must parse");
        let mut session = Session::empty(parsed.script());
        session.layout = Layout {
            pc: 240,
            key: 241,
            program: 242,
            cells: 243,
        };
        let fields = HashMap::from_iter([
            ("bytes".into(), Value::Program),
            ("r".into(), Value::Registers),
        ]);
        let mut invocation = Invocation {
            session: &session,
            program: &[1, 6, 20],
            pc: 0,
            key: 2,
            handler: session.declared("f"),
            fields: &fields,
            decrypted: &Default::default(),
            known: &[],
        };
        let mut trace = Traces::record(&invocation).expect("test handler must record");
        for (pc, key) in [(0, 2), (1, 9)] {
            invocation.pc = pc;
            invocation.key = key;
            let expected = explore::explore(&invocation).expect("test handler must execute");
            assert_eq!(
                trace.run(&invocation).expect("recorded branch must match"),
                expected
                    .taken
                    .into_iter()
                    .map(|w| w.path)
                    .collect::<Vec<_>>()
            );
        }
        invocation.pc = 2;
        assert!(trace.run(&invocation).is_none(), "branch outcome changed");
        invocation.pc = 3;
        assert!(
            trace.run(&invocation).is_none(),
            "operand is past the program"
        );
    }
}
