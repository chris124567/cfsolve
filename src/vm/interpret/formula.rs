//! Integer formulas captured from scripts, evaluated with JavaScript's number semantics.
//!
//! The obfuscator varies the arithmetic of some helpers per build. A [`super::pattern`]
//! template captures such arithmetic as a formula over named inputs instead of fixing it.

use oxc::ast::ast::{Expression, IdentifierReference};
use oxc::syntax::operator::BinaryOperator;

use crate::js;
use crate::vm::convert;
use crate::vm::value::Value;

/// An expression of numeric literals, named inputs, indexed inputs, and arithmetic or bitwise
/// operators.
#[derive(Clone)]
pub(super) enum Formula<K = String> {
    Number(f64),
    Input(K),
    Index {
        input: K,
        index: Box<Formula<K>>,
    },
    Binary {
        operator: BinaryOperator,
        left: Box<Formula<K>>,
        right: Box<Formula<K>>,
    },
}

/// A formula input's value.
pub(super) enum Input<'a, 'ast> {
    Number(f64),
    Array(&'a [Value<'ast>]),
    Bytes(&'a [u8]),
}

impl Formula {
    /// Compiles `expression`, with each subexpression in the form `normal` gives it, naming each
    /// identifier with `name`. Returns `None` for anything outside the supported forms.
    pub(super) fn compile<'e>(
        expression: &'e Expression<'e>,
        normal: &impl Fn(&'e Expression<'e>) -> &'e Expression<'e>,
        name: &impl Fn(&IdentifierReference<'_>) -> Option<String>,
    ) -> Option<Self> {
        let compile = |expression| Self::compile(expression, normal, name);
        Some(match normal(expression).without_parentheses() {
            Expression::NumericLiteral(number) => Self::Number(number.value),
            Expression::Identifier(identifier) => Self::Input(name(identifier)?),
            Expression::ComputedMemberExpression(member) => {
                let Expression::Identifier(input) = normal(&member.object) else {
                    return None;
                };
                Self::Index {
                    input: name(input)?,
                    index: Box::new(compile(&member.expression)?),
                }
            }
            Expression::BinaryExpression(binary) if js::is_integer_operator(binary.operator) => {
                Self::Binary {
                    operator: binary.operator,
                    left: Box::new(compile(&binary.left)?),
                    right: Box::new(compile(&binary.right)?),
                }
            }
            _ => return None,
        })
    }

    /// Resolve names once, before evaluating a formula for each byte.
    pub(super) fn bind(self, inputs: &[&str]) -> Option<Formula<usize>> {
        let slot = |name: &str| inputs.iter().position(|&input| input == name);
        Some(match self {
            Self::Number(n) => Formula::Number(n),
            Self::Input(name) => Formula::Input(slot(&name)?),
            Self::Index { input, index } => Formula::Index {
                input: slot(&input)?,
                index: Box::new(index.bind(inputs)?),
            },
            Self::Binary {
                operator,
                left,
                right,
            } => Formula::Binary {
                operator,
                left: Box::new(left.bind(inputs)?),
                right: Box::new(right.bind(inputs)?),
            },
        })
    }
}

impl Formula<usize> {
    pub(super) fn evaluate(&self, inputs: &[Input<'_, '_>]) -> Option<f64> {
        Some(match self {
            Self::Number(number) => *number,
            Self::Input(name) => match inputs.get(*name)? {
                Input::Number(number) => *number,
                Input::Array(_) | Input::Bytes(_) => return None,
            },
            Self::Index { input: name, index } => {
                let index = convert::index(index.evaluate(inputs)?)?;
                match inputs.get(*name)? {
                    Input::Array(elements) => match elements.get(index)? {
                        Value::Number(number) => *number,
                        _ => return None,
                    },
                    Input::Bytes(bytes) => f64::from(*bytes.get(index)?),
                    Input::Number(_) => return None,
                }
            }
            Self::Binary {
                operator,
                left,
                right,
            } => js::arithmetic(*operator, left.evaluate(inputs)?, right.evaluate(inputs)?)?,
        })
    }
}
