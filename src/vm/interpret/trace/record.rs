//! Record the supported subset of a slot plan. Unsupported operations, unbounded
//! paths and uncertain aliases abort recording without committing handler state.

use std::cell::RefCell;
use std::mem;
use std::rc::Rc;

use oxc::ast::ast::Function;
use oxc::syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};

use self::Operand::{Fixed, Number, Symbolic, Text};
use super::{Action, Expr, Id, Op, Output, Table, Trace, Traces};
use crate::js;
use crate::vm::interpret::access::Key;
use crate::vm::interpret::intrinsic::{self, Intrinsic};
use crate::vm::interpret::plan::{Expression, Name, Property, Statement, Target};
use crate::vm::interpret::register_helpers::Helper;
use crate::vm::interpret::run::Frame;
use crate::vm::interpret::{Builtin, Invocation, Routine, Run, evaluate, semantics};
use crate::vm::registers::{Member, Slots, Stored};
use crate::vm::value::{Callable, Value};
use crate::vm::{Constant, HashMap, Term, convert};

#[derive(Clone)]
enum Operand<'a> {
    /// A value independent of the instruction operands.
    Fixed(Value<'a>),
    /// A numeric result that may vary with the instruction.
    Number(Id),
    /// A register-dependent expression to materialize in the listing.
    Symbolic(Expr),
    Text(Id),
    Chars(Vec<Id>),
    Cell(Id),
    Array(Vec<Operand<'a>>),
    Object(Rc<RefCell<HashMap<String, Operand<'a>>>>),
    Closure,
}

impl<'a> Operand<'a> {
    fn id(&self) -> Option<Id> {
        if let Number(i) = self { Some(*i) } else { None }
    }

    fn expr(&self) -> Option<Expr> {
        Some(match self {
            Fixed(v) if v.is_immutable() => Expr::Constant(v.expr()),
            Number(i) => Expr::Number(*i),
            Symbolic(e) => e.clone(),
            Text(i) => Expr::String(*i),
            Operand::Chars(v) => Expr::Chars(v.clone()),
            _ => return None,
        })
    }
}

/// Records one path of a slot plan. Only local assignments, explicit register
/// and cell effects, and write-only caches can be represented. Any operation
/// we cannot model stops recording for this instruction.
struct Builder<'s, 'a> {
    invocation: &'s Invocation<'s, 'a>,
    run: Run<'a, 's>,
    trace: Trace<'a>,
    output: Output,
    locals: Vec<Option<Operand<'a>>>,
    this: Operand<'a>,
    returned: Option<Operand<'a>>,
    pc: Id,
    key: Id,
    written: Vec<Id>,
    tag: Option<(Id, Id)>,
    budget: usize,
    depth: usize,
    decisions: Vec<bool>,
    taken: usize,
    temp: usize,
    thrown: bool,
    prefix: usize,
    mutations: Vec<Table<'a>>,
    closed: bool,
}

impl<'s, 'a> Builder<'s, 'a> {
    /// The different symbolic paths usually start with the same operand
    /// calculation. Reuse that prefix until the first different operation.
    fn emit(&mut self, op: Op<'a>, value: f64) -> Id {
        if let Some(previous) = self.trace.ops.get(self.prefix) {
            let matched = match (&op, previous) {
                (Op::Const(a), Op::Const(b)) => a.to_bits() == b.to_bits(),
                (Op::Byte(a), Op::Byte(b))
                | (Op::Register(a), Op::Register(b))
                | (Op::ValidInteger(a), Op::ValidInteger(b))
                | (Op::Destination(a), Op::Destination(b)) => a == b,
                (Op::Math(f, a, b), Op::Math(g, c, d)) => a == c && b == d && f == g,
                (Op::Test(a, b, c, d), Op::Test(e, f, g, h)) => {
                    a == e && b == f && c == g && d == h
                }
                (Op::Truth(a, b), Op::Truth(c, d)) => a == c && b == d,
                (Op::Unary(a, b), Op::Unary(c, d)) => a == c && b == d,
                (Op::Table(a, b), Op::Table(c, d)) => b == d && Rc::ptr_eq(a, c),
                _ => false,
            };
            if matched {
                self.prefix += 1;
                return self.prefix + 1;
            }
            self.prefix = usize::MAX;
        }
        let i = self.trace.values.len();
        self.trace.ops.push(op);
        self.trace.values.push(value);
        i
    }

    fn constant(&mut self, x: f64) -> Operand<'a> {
        Number(self.emit(Op::Const(x), x))
    }

    fn value(&mut self, v: Value<'a>) -> Operand<'a> {
        match v {
            Value::Number(x) => self.constant(x),
            v => Fixed(v),
        }
    }

    fn at(&self, i: Id) -> f64 {
        self.trace.values[i]
    }

    fn test(&mut self, v: &Operand<'a>) -> Option<bool> {
        match v {
            Fixed(v) => v.truthy(),
            Number(i) => {
                let t = super::truth(self.at(*i));
                self.emit(Op::Truth(*i, t), 0.0);
                Some(t)
            }
            Operand::Array(_) | Operand::Object(_) => Some(true),
            Symbolic(expr) => {
                let Expr::Binary(
                    op @ (BinaryOperator::StrictEquality | BinaryOperator::StrictInequality),
                    left,
                    right,
                ) = expr
                else {
                    return if self.output.conditions.is_empty() {
                        self.choose(expr)
                    } else {
                        None
                    };
                };
                match (&**left, &**right) {
                    (Expr::Register(_), Expr::Constant(Term::Const(Constant::Undefined)))
                    | (
                        Expr::Unary(UnaryOperator::Typeof, _),
                        Expr::Constant(Term::Const(Constant::String(_))),
                    ) => {}
                    _ => return None,
                }
                for (prev, t) in &self.output.conditions {
                    let Expr::Binary(
                        old @ (BinaryOperator::StrictEquality | BinaryOperator::StrictInequality),
                        l,
                        _,
                    ) = prev
                    else {
                        return None;
                    };
                    match (&**left, &**l) {
                        (Expr::Register(i), Expr::Register(j)) if i == j => {
                            return Some(*t == (*old == *op));
                        }
                        (Expr::Unary(..), Expr::Unary(..)) => return None,
                        (Expr::Register(_), Expr::Register(_)) => return None,
                        _ => {}
                    }
                }
                self.choose(expr)
            }
            _ => None,
        }
    }

    fn choose(&mut self, expr: &Expr) -> Option<bool> {
        if self.taken == self.decisions.len() {
            self.decisions.push(true);
        }
        let result = self.decisions[self.taken];
        self.taken += 1;
        self.output.conditions.push((expr.clone(), result));
        Some(result)
    }

    fn refine(&mut self, v: Operand<'a>) -> Option<Operand<'a>> {
        if let Symbolic(ref expr) = v {
            for index in 0..self.output.conditions.len() {
                let (cond, t) = &self.output.conditions[index];
                let Expr::Binary(
                    op @ (BinaryOperator::StrictEquality | BinaryOperator::StrictInequality),
                    l,
                    r,
                ) = cond
                else {
                    continue;
                };
                if *t != (*op == BinaryOperator::StrictEquality) {
                    continue;
                }
                if let (Expr::Register(i), Expr::Register(j)) = (&**l, expr) {
                    let undefined = matches!(**r, Expr::Constant(Term::Const(Constant::Undefined)));
                    let equal = self.at(*i) == self.at(*j);
                    if i != j {
                        self.emit(Op::Test(BinaryOperator::StrictEquality, *i, *j, equal), 0.0);
                    }
                    if equal && undefined {
                        return Some(Fixed(Value::Undefined));
                    }
                }
                if matches!(expr, Expr::Unary(UnaryOperator::Typeof, _)) {
                    return None;
                }
            }
        }
        Some(v)
    }

    fn temp(&mut self, e: Expr) -> Operand<'a> {
        let i = self.temp;
        self.temp += 1;
        self.output.effects.push(Action::Let(i, e));
        Symbolic(Expr::Constant(Term::Temp(i)))
    }

    fn binary(
        &mut self,
        op: BinaryOperator,
        l: Operand<'a>,
        r: Operand<'a>,
    ) -> Option<Operand<'a>> {
        if op == BinaryOperator::Addition
            && let Text(i) = &r
        {
            match l {
                Fixed(Value::String(ref s)) if s.is_empty() => {
                    return Some(Operand::Chars(vec![*i]));
                }
                Operand::Chars(mut v) => {
                    v.push(*i);
                    return Some(Operand::Chars(v));
                }
                _ => {}
            }
        }
        if let (Number(a), Number(b)) = (&l, &r) {
            let (x, y) = (self.at(*a), self.at(*b));
            if let Some(f) = semantics::numeric(op) {
                return Some(Number(self.emit(Op::Math(op, *a, *b), f(x, y))));
            }
            if let Some(t) = js::compare(op, x, y) {
                self.emit(Op::Test(op, *a, *b, t), 0.0);
                return Some(Fixed(Value::Bool(t)));
            }
        }
        if let (Fixed(a), Fixed(b)) = (&l, &r) {
            if !a.is_immutable() || !b.is_immutable() {
                return None;
            }
            return Some(self.value(evaluate::binary_value(op, a.clone(), b.clone())));
        }
        if matches!(
            op,
            BinaryOperator::StrictEquality | BinaryOperator::StrictInequality
        ) && matches!(
            (&l, &r),
            (Number(_), Fixed(Value::Undefined | Value::Null))
                | (Fixed(Value::Undefined | Value::Null), Number(_))
        ) {
            return Some(Fixed(Value::Bool(op == BinaryOperator::StrictInequality)));
        }
        if matches!(l, Symbolic(_)) || matches!(r, Symbolic(_)) {
            let (mut a, mut b) = (l.expr()?, r.expr()?);
            if op.is_equality() && !matches!(l, Symbolic(_)) {
                mem::swap(&mut a, &mut b);
            }
            return Some(Symbolic(Expr::Binary(op, Box::new(a), Box::new(b))));
        }
        None
    }

    fn get(&mut self, obj: Operand<'a>, key: Operand<'a>) -> Option<Operand<'a>> {
        // Cache writes can be elided only if this path never reads the
        // mutated array again, through any alias.
        if let Fixed(Value::Array(table)) = &obj
            && self.mutations.iter().any(|v| Rc::ptr_eq(v, table))
        {
            return None;
        }
        match (&obj, &key) {
            (Operand::Array(values), Number(i)) => {
                let x = self.at(*i);
                let idx = convert::index(x)?;
                let expected = self.constant(x).id()?;
                self.emit(
                    Op::Test(BinaryOperator::StrictEquality, *i, expected, true),
                    0.0,
                );
                return values.get(idx).cloned();
            }
            (Operand::Object(obj), Fixed(Value::String(name))) => {
                return obj.borrow().get(&name.text()?).cloned();
            }
            (Fixed(Value::Program), Number(i)) => {
                let byte = *self.invocation.program.get(convert::index(self.at(*i))?)?;
                return Some(Number(self.emit(Op::Byte(*i), byte as f64)));
            }
            (Fixed(Value::Object(props)), Number(_)) if props.borrow().is_empty() => {
                return Some(Fixed(Value::Undefined));
            }
            (Fixed(Value::Array(table)), Number(i)) => {
                let index = convert::index(self.at(*i))?;
                let elements = table.borrow();
                if matches!(elements.get(index), Some(Value::String(_))) {
                    return Some(Text(self.emit(Op::Table(Rc::clone(table), *i), 0.0)));
                }
                if elements.iter().all(|v| matches!(v, Value::Undefined)) {
                    return Some(Fixed(Value::Undefined));
                }
                return None;
            }
            (Fixed(Value::Cells), Number(i)) => {
                convert::position(self.at(*i))?;
                self.emit(Op::Position(*i), 0.0);
                return Some(Operand::Cell(*i));
            }
            (Operand::Cell(i), Fixed(Value::String(_))) => return Some(Symbolic(Expr::Cell(*i))),
            (Symbolic(_), Fixed(Value::String(s)))
                if matches!(s.text()?.as_str(), "call" | "apply") =>
            {
                return None;
            }
            (Symbolic(_), _) => {
                return Some(Symbolic(Expr::Get(
                    Box::new(obj.expr()?),
                    Box::new(key.expr()?),
                )));
            }
            (Fixed(Value::Registers), Fixed(Value::String(name))) => {
                match Member::of(&name.text()?)? {
                    Member::Pc => return Some(Number(self.pc)),
                    Member::Key => return Some(Number(self.key)),
                    _ => {}
                }
            }
            _ => {}
        }
        let (Fixed(object), Fixed(key)) = (obj, key) else {
            return None;
        };
        if !matches!(
            object,
            Value::Machine | Value::Registers | Value::Program | Value::Object(_) | Value::Array(_)
        ) {
            return None;
        }
        let v = self.run.get(&object, &Key::from(key)).ok()?;
        if v.is_symbolic() {
            return None;
        }
        Some(self.value(v))
    }

    /// Only input registers have a simple symbolic representation. For a
    /// read after a write, guard against aliasing the destination.
    fn read(&mut self, i: Id) -> Option<Operand<'a>> {
        let x = self.at(i);
        super::regular_register(self.invocation, x)?;
        for index in 0..self.written.len() {
            let j = self.written[index];
            if self.at(j) == x {
                return None;
            }
            self.emit(Op::Test(BinaryOperator::StrictEquality, i, j, false), 0.0);
        }
        self.emit(Op::Register(i), x);
        self.refine(Symbolic(Expr::Register(i)))
    }

    fn call(
        &mut self,
        callee: Operand<'a>,
        this: Operand<'a>,
        args: Vec<Operand<'a>>,
    ) -> Option<Operand<'a>> {
        if let Symbolic(e) = callee {
            if matches!(e, Expr::Constant(Term::Global(_))) {
                return None;
            }
            let this = match this {
                Fixed(Value::Undefined) => None,
                Symbolic(Expr::Register(i)) => match &e {
                    Expr::Get(o, _) if matches!(&**o, Expr::Register(j) if *j==i) => None,
                    Expr::Register(_) => Some(Box::new(Expr::Register(i))),
                    _ => return None,
                },
                _ => return None,
            };
            return Some(self.temp(Expr::Call(
                Box::new(e),
                this,
                args.iter().map(Operand::expr).collect::<Option<_>>()?,
            )));
        }
        let Fixed(Value::Function(f)) = callee else {
            return None;
        };
        match &*f {
            Callable::Bound {
                target,
                this,
                arguments,
            } if arguments.is_empty() => {
                return self.call(Fixed(target.clone()), Fixed(this.clone()), args);
            }
            Callable::Call(target) => {
                let mut iter = args.into_iter();
                return self.call(Fixed(target.clone()), iter.next()?, iter.collect());
            }
            Callable::Builtin(Builtin::Call) => {
                let mut iter = args.into_iter();
                return self.call(this, iter.next()?, iter.collect());
            }
            Callable::Builtin(Builtin::Apply) => {
                let [receiver, Operand::Array(list)] = args.as_slice() else {
                    return None;
                };
                return self.call(this, receiver.clone(), list.clone());
            }
            Callable::Builtin(Builtin::ReflectApply) => {
                let [target, receiver, Operand::Array(list)] = args.as_slice() else {
                    return None;
                };
                return self.call(target.clone(), receiver.clone(), list.clone());
            }
            // Match the interpreter's validation sets. A newly allocated
            // array can be added, but querying it is not supported here.
            Callable::Builtin(Builtin::Has)
                if matches!(&this, Fixed(Value::Set(_)))
                    && matches!(
                        args.as_slice(),
                        [Fixed(
                            Value::Cells | Value::Machine | Value::Program | Value::Registers
                        )]
                    ) =>
            {
                return Some(Fixed(Value::Bool(true)));
            }
            Callable::Builtin(Builtin::Add)
                if matches!(&this, Fixed(Value::Set(_)))
                    && matches!(args.as_slice(), [Operand::Array(_)]) =>
            {
                return Some(this);
            }
            Callable::Builtin(Builtin::MapGet) if matches!(&this, Fixed(Value::Map(map)) if map.borrow().is_empty()) =>
            {
                return Some(Fixed(Value::Undefined));
            }
            _ => {}
        }
        let Callable::Script {
            function, scope, ..
        } = &*f
        else {
            return None;
        };
        let session = self.invocation.session;
        if let Some(intrinsic) = session.intrinsics.get(&intrinsic::address(function)) {
            let undefined = Fixed(Value::Undefined);
            return Some(match (intrinsic, args.as_slice()) {
                (Intrinsic::Register(Helper::Number), [n @ Number(_), ..]) => n.clone(),
                (Intrinsic::Register(Helper::Mask), [Fixed(Value::Registers), ..]) => undefined,
                (
                    Intrinsic::Register(Helper::Pc { returns }),
                    [Fixed(Value::Registers), Number(i), ..],
                ) => {
                    self.emit(Op::ValidInteger(*i), 0.0);
                    self.pc = *i;
                    if *returns { Number(*i) } else { undefined }
                }
                (
                    Intrinsic::Register(Helper::Key { returns }),
                    [Fixed(Value::Registers), Number(i), ..],
                ) => {
                    self.emit(Op::ValidInteger(*i), 0.0);
                    self.key = *i;
                    if *returns { Number(*i) } else { undefined }
                }
                (Intrinsic::Register(Helper::Read), [Fixed(Value::Registers), Number(i)])
                    if self.at(*i) == session.layout.cells as f64 && self.written.is_empty() =>
                {
                    let cells = self.constant(session.layout.cells as f64).id()?;
                    self.emit(
                        Op::Test(BinaryOperator::StrictEquality, *i, cells, true),
                        0.0,
                    );
                    Fixed(Value::Cells)
                }
                (Intrinsic::Register(Helper::Read), [Fixed(Value::Registers), Number(i)]) => {
                    self.read(*i)?
                }
                (Intrinsic::Register(Helper::Write), [Fixed(Value::Registers), Number(i), val]) => {
                    self.emit(Op::Destination(*i), 0.0);
                    self.written.push(*i);
                    self.output.effects.push(Action::Set(*i, val.expr()?));
                    undefined
                }
                _ => return None,
            });
        }
        if session
            .record_decoder
            .is_some_and(|d| std::ptr::eq(d, *function))
        {
            return None;
        }
        let prev = self.closed;
        self.closed = scope.is_some();
        let val = self.function(function, this, args);
        self.closed = prev;
        val
    }

    fn function(
        &mut self,
        f: &'a Function<'a>,
        this: Operand<'a>,
        args: Vec<Operand<'a>>,
    ) -> Option<Operand<'a>> {
        if self.depth >= 12 {
            return None;
        }
        let session = self.invocation.session;
        let plan = session
            .compiled
            .slots(session.script, Routine::function(f)?)?;
        if plan.arguments.is_some() {
            return None;
        }
        let locals = mem::replace(&mut self.locals, vec![None; plan.locals]);
        let receiver = mem::replace(&mut self.this, this);
        self.depth += 1;
        let mut args = args.into_iter();
        for name in &plan.parameters {
            let Name::Local(i, _) = name else { return None };
            self.locals[*i] = Some(args.next().unwrap_or(Fixed(Value::Undefined)));
        }
        self.block(&plan.body)?;
        self.depth -= 1;
        self.locals = locals;
        self.this = receiver;
        Some(self.returned.take().unwrap_or(Fixed(Value::Undefined)))
    }

    fn block(&mut self, body: &[Statement<'a>]) -> Option<()> {
        for s in body {
            self.statement(s)?;
            if self.returned.is_some() {
                break;
            }
        }
        Some(())
    }

    fn statement(&mut self, s: &Statement<'a>) -> Option<()> {
        self.budget = self.budget.checked_sub(1)?;
        match s {
            Statement::Throw(e) => {
                let Symbolic(x) = self.eval(e)? else {
                    return None;
                };
                self.output.effects.push(Action::Throw(x));
                self.thrown = true;
                return None;
            }
            Statement::Empty => {}
            Statement::Expression(e) => {
                self.eval(e)?;
            }
            Statement::Declare(decls) => {
                for d in decls {
                    let Name::Local(i, _) = d.name else {
                        return None;
                    };
                    if d.keeps && self.locals[i].is_some() {
                        continue;
                    }
                    self.locals[i] = Some(match &d.init {
                        Some(e) => self.eval(e)?,
                        None => Fixed(Value::Undefined),
                    });
                }
            }
            Statement::Block(body) => self.block(body)?,
            Statement::If(e, yes, no) => {
                let v = self.eval(e)?;
                if self.test(&v)? {
                    self.statement(yes)?
                } else if let Some(no) = no {
                    self.statement(no)?
                }
            }
            Statement::Return(e) => {
                self.returned = Some(match e {
                    Some(e) => self.eval(e)?,
                    None => Fixed(Value::Undefined),
                })
            }
            Statement::Loop {
                init,
                test,
                update,
                body,
                body_first,
                ..
            } => {
                if let Some(s) = init {
                    self.statement(s)?
                }
                let mut first = *body_first;
                loop {
                    if !first && let Some(test) = test {
                        let v = self.eval(test)?;
                        if matches!(v, Symbolic(_)) {
                            return None;
                        }
                        if !self.test(&v)? {
                            break;
                        }
                    }
                    first = false;
                    self.statement(body)?;
                    if self.returned.is_some() {
                        break;
                    }
                    if let Some(e) = update {
                        self.eval(e)?;
                    }
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn eval(&mut self, e: &Expression<'a>) -> Option<Operand<'a>> {
        self.budget = self.budget.checked_sub(1)?;
        Some(match e {
            Expression::Constant(v) => self.value(v.clone()),
            Expression::Name(Name::Local(i, _)) => self.refine(self.locals[*i].clone()?)?,
            Expression::Name(Name::Scoped(b)) => {
                if self.closed {
                    return None;
                }
                let v = self.run.lookup(*b).ok()?;
                self.value(v)
            }
            Expression::This => self.this.clone(),
            Expression::Sequence(items) => {
                let mut result = Fixed(Value::Undefined);
                for item in items {
                    result = self.eval(item)?
                }
                result
            }
            Expression::Member(object, p) => {
                let obj = self.eval(object)?;
                let key = match p {
                    Property::Name(s) => Fixed(Value::string(s)),
                    Property::Computed(k) => self.eval(k)?,
                };
                self.get(obj, key)?
            }
            Expression::Conditional(t, y, n) => {
                let v = self.eval(t)?;
                if self.test(&v)? {
                    self.eval(y)?
                } else {
                    self.eval(n)?
                }
            }
            Expression::Logical {
                operator,
                left,
                right,
                ..
            } => {
                let l = self.eval(left)?;
                if matches!(l, Symbolic(_)) {
                    return None;
                }
                let take = match operator {
                    LogicalOperator::And => self.test(&l)?,
                    LogicalOperator::Or => !self.test(&l)?,
                    _ => return None,
                };
                if take { self.eval(right)? } else { l }
            }
            Expression::Unary(op, e) => {
                let v = self.eval(e)?;
                match (*op, v) {
                    (UnaryOperator::LogicalNot, v @ Number(_)) => {
                        Fixed(Value::Bool(!self.test(&v)?))
                    }
                    (UnaryOperator::Typeof, Number(_)) => Fixed(Value::string("number")),
                    (UnaryOperator::Typeof, Text(_) | Operand::Chars(_)) => {
                        Fixed(Value::string("string"))
                    }
                    (
                        UnaryOperator::BitwiseNot
                        | UnaryOperator::UnaryNegation
                        | UnaryOperator::UnaryPlus,
                        Number(i),
                    ) => Number(self.emit(Op::Unary(*op, i), super::unary(*op, self.at(i)))),
                    (_, Fixed(v)) => self.value(semantics::unary_value(*op, v)),
                    (_, Symbolic(expr)) => Symbolic(Expr::Unary(*op, Box::new(expr))),
                    _ => return None,
                }
            }
            Expression::Binary(op, l, r)
            | Expression::Arithmetic {
                operator: op,
                left: l,
                right: r,
                ..
            } => {
                let l = self.eval(l)?;
                let r = self.eval(r)?;
                self.binary(*op, l, r)?
            }
            Expression::Assign(Target::Member(obj, Property::Name(name)), Some(_), e) => {
                let Fixed(Value::Registers) = self.eval(obj)? else {
                    return None;
                };
                self.eval(e)?;
                self.get(Fixed(Value::Registers), Fixed(Value::string(name)))?
            }
            Expression::Assign(Target::Member(obj, p), None, e) => {
                let obj = self.eval(obj)?;
                let key = match p {
                    Property::Name(s) => Fixed(Value::string(s)),
                    Property::Computed(e) => self.eval(e)?,
                };
                let val = self.eval(e)?;
                match (obj, key) {
                    (Fixed(Value::RegisterSlots(Slots::Tags)), Number(i)) if self.tag.is_none() => {
                        self.emit(Op::Destination(i), 0.0);
                        self.tag = Some((i, val.id()?));
                    }
                    (Fixed(Value::RegisterSlots(Slots::Values)), Number(i)) => {
                        let (j, tag) = self.tag.take()?;
                        if self.at(i) != self.at(j) {
                            return None;
                        }
                        self.emit(Op::Test(BinaryOperator::StrictEquality, i, j, true), 0.0);
                        self.emit(Op::Tag(tag, crate::js::int32(self.at(tag))), 0.0);
                        let stored = match Stored::of(self.at(tag)) {
                            Stored::Plain => val.clone(),
                            Stored::Integer(upper) => {
                                val.id()?;
                                let n = self.constant(upper as f64);
                                self.binary(BinaryOperator::BitwiseXOR, n, val.clone())?
                            }
                            Stored::Boolean(upper) => {
                                val.id()?;
                                let n = self.constant(upper as f64);
                                let bits =
                                    self.binary(BinaryOperator::BitwiseXOR, val.clone(), n)?;
                                let zero = self.constant(0.0);
                                self.binary(BinaryOperator::StrictInequality, bits, zero)?
                            }
                            Stored::Record => {
                                let Operand::Array(fields) = &val else {
                                    return None;
                                };
                                let [Fixed(Value::Program), nums @ .., Operand::Array(key)] =
                                    fields.as_slice()
                                else {
                                    return None;
                                };
                                let ids = |values: &[Operand<'a>]| {
                                    values.iter().map(Operand::id).collect::<Option<Vec<_>>>()
                                };
                                self.written.push(i);
                                self.output
                                    .effects
                                    .push(Action::Record(i, ids(nums)?, ids(key)?));
                                return Some(val);
                            }
                        };
                        self.written.push(i);
                        self.output.effects.push(Action::Set(i, stored.expr()?));
                    }
                    (Fixed(Value::Registers), Fixed(Value::String(k)))
                        if matches!(
                            Member::of(&k.text()?),
                            Some(
                                Member::Mask | Member::Integer | Member::PcIndex | Member::KeyIndex
                            )
                        ) => {}
                    (Symbolic(obj), key) => self.output.effects.push(Action::Property(Box::new([
                        obj,
                        key.expr()?,
                        val.expr()?,
                    ]))),
                    (Operand::Cell(i), _) => {
                        self.output.effects.push(Action::SetCell(i, val.expr()?))
                    }
                    (Operand::Object(o), Fixed(Value::String(k))) => {
                        o.borrow_mut().insert(k.text()?, val.clone());
                    }
                    (Fixed(Value::Array(a)), Number(i)) if matches!(val, Operand::Array(_)) => {
                        self.emit(Op::Destination(i), 0.0);
                        self.mutations.push(a);
                    }
                    _ => return None,
                }
                val
            }
            Expression::Assign(Target::Name(Name::Local(i, _)), op, e) => {
                let old = self.locals[*i].clone();
                let v = self.eval(e)?;
                let v = if let Some(op) = op {
                    self.binary(*op, old?, v)?
                } else {
                    v
                };
                self.locals[*i] = Some(v.clone());
                v
            }
            Expression::Update {
                target: Target::Name(Name::Local(i, _)),
                operator,
                prefix,
            } => {
                let old = self.locals[*i].clone()?;
                old.id()?;
                let step = self.constant(
                    if *operator == oxc::syntax::operator::UpdateOperator::Increment {
                        1.
                    } else {
                        -1.
                    },
                );
                let new = self.binary(BinaryOperator::Addition, old.clone(), step)?;
                self.locals[*i] = Some(new.clone());
                if *prefix { new } else { old }
            }
            Expression::Function(..) => Operand::Closure,
            Expression::Object(properties) => {
                let mut obj = HashMap::default();
                for (p, e) in properties {
                    let Property::Name(k) = p else { return None };
                    obj.entry(k.to_string()).or_insert(self.eval(e)?);
                }
                Operand::Object(Rc::new(RefCell::new(obj)))
            }
            Expression::New(callee, args) if args.is_empty() => {
                let Fixed(global) = self.eval(callee)? else {
                    return None;
                };
                if matches!(&global, Value::Function(f) if matches!(&**f, Callable::Builtin(_))) {
                    return None;
                }
                let Term::Global(name) = global.expr() else {
                    return None;
                };
                self.temp(Expr::Constant(Term::New {
                    callee: Box::new(Term::Global(name)),
                    arguments: vec![],
                }))
            }
            Expression::Array(elements) => Operand::Array(
                elements
                    .iter()
                    .map(|e| self.eval(e.as_ref()?))
                    .collect::<Option<_>>()?,
            ),
            Expression::Call(callee, args) if !matches!(**callee, Expression::Member(..)) => {
                let c = self.eval(callee)?;
                let args = args.iter().map(|e| self.eval(e)).collect::<Option<_>>()?;
                self.call(c, Fixed(Value::Undefined), args)?
            }
            _ => return None,
        })
    }
}

impl<'a> Traces<'a> {
    /// Explore true branches before false branches, just like `explore`.
    pub(super) fn record(invocation: &Invocation<'_, 'a>) -> Option<Trace<'a>> {
        let mut trace = Trace {
            order: vec![],
            ops: vec![],
            values: vec![invocation.pc as f64, invocation.key as f64],
            paths: Vec::new(),
        };
        let mut decisions = vec![];
        loop {
            let mut run = Run::handler(invocation, vec![]);
            run.frames.push(Frame::new(Value::Undefined));
            let mut builder = Builder {
                invocation,
                run,
                trace,
                output: Output::default(),
                locals: vec![],
                this: Fixed(Value::Undefined),
                returned: None,
                pc: 0,
                key: 1,
                written: vec![],
                tag: None,
                budget: 4096,
                depth: 0,
                decisions,
                taken: 0,
                temp: 0,
                thrown: false,
                prefix: 0,
                mutations: vec![],
                closed: false,
            };
            let done = builder.function(
                invocation.handler,
                Fixed(Value::Undefined),
                vec![Fixed(Value::Machine)],
            );
            if !builder.thrown {
                done?;
                builder.output.exit = Some((builder.pc, builder.key));
            }
            trace = builder.trace;
            trace.paths.push(builder.output);
            decisions = builder.decisions;
            while decisions.last() == Some(&false) {
                decisions.pop();
            }
            if decisions.is_empty() {
                break;
            }
            if trace.paths.len() >= 8 {
                return None;
            }
            *decisions.last_mut()? = false;
        }
        trace.schedule();
        Some(trace)
    }
}
