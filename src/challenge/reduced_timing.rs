//! Recovers the format the iframe uses to summarize resource timings, then converts this
//! client's fetch measurements to that format. Depending on the build, entries contain rounded-down
//! phase durations or the original timestamps.

use oxc::ast::ast::{AssignmentTarget, Expression, FunctionBody};
use oxc::syntax::operator::BinaryOperator;

use crate::challenge::expression::{self, BuiltObject, ObjectField};
use crate::js::ast::{self, Binding, Script};
use crate::js::{JsObject, JsValue, json};
use crate::resource_timing::{Reported, ResourceMeasurement};

/// The resource timing property represented by an output field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measure {
    Name,
    /// `Math.floor(responseEnd - responseStart)`.
    Response,
    /// `Math.floor(responseStart - requestStart)`.
    Request,
    /// `Math.floor(duration)`.
    Duration,
    Transfer,
    Body,
    /// Original timestamps: `startTime`, `requestStart`, `responseStart`, `responseEnd`, and
    /// `duration`.
    Start,
    RequestStart,
    ResponseStart,
    ResponseEnd,
    ExactDuration,
}

/// A resource load with its name, start time, and measured phases. The start time is in
/// milliseconds from the document's time origin. The response ends when the load finishes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Entry<'a> {
    pub name: &'a str,
    pub start: f64,
    pub measured: ResourceMeasurement,
}

/// Maps collected resource timings to the six fields sent under the collection's option name.
#[derive(Debug, Clone)]
pub struct ResourceTiming {
    /// The option the session collects its entries under.
    pub option: String,
    /// Output keys and their measurements, in insertion order.
    pub fields: Vec<(String, Measure)>,
}

impl ResourceTiming {
    /// Converts a load to the resource timing format used by this session.
    #[must_use]
    pub(crate) fn reduce(&self, entry: &Entry<'_>) -> JsValue {
        let measured = &entry.measured;
        // Restricted entries report a response start of zero; see
        // `ResourceMeasurement::restricted`.
        let response_end = entry.start + measured.duration;
        let response_start = response_end - measured.response;
        let request_start = response_start - measured.request;
        self.build(|measure| match measure {
            Measure::Name => json!(entry.name),
            Measure::Response => json!(measured.response.floor()),
            Measure::Request => json!(measured.request.floor()),
            Measure::Duration => json!(measured.duration.floor()),
            Measure::Transfer => json!(measured.transfer_size),
            Measure::Body => json!(measured.body_size),
            Measure::Start => json!(entry.start),
            Measure::RequestStart => json!(request_start),
            Measure::ResponseStart => json!(response_start),
            Measure::ResponseEnd => json!(response_end),
            Measure::ExactDuration => json!(measured.duration),
        })
    }

    /// Converts an entry of the iframe's own timeline to the session format.
    #[must_use]
    pub(crate) fn report(&self, entry: &Reported) -> JsValue {
        self.build(|measure| match measure {
            Measure::Name => json!(entry.name),
            Measure::Response => json!((entry.response_end - entry.response_start).floor()),
            Measure::Request => json!((entry.response_start - entry.request_start).floor()),
            Measure::Duration => json!(entry.duration.floor()),
            Measure::Transfer => json!(entry.transfer_size),
            Measure::Body => json!(entry.body_size),
            Measure::Start => json!(entry.start),
            Measure::RequestStart => json!(entry.request_start),
            Measure::ResponseStart => json!(entry.response_start),
            Measure::ResponseEnd => json!(entry.response_end),
            Measure::ExactDuration => json!(entry.duration),
        })
    }

    fn build(&self, value: impl Fn(Measure) -> JsValue) -> JsValue {
        let reduced = self
            .fields
            .iter()
            .map(|(name, measure)| (name.clone(), value(*measure)));
        JsValue::Object(JsObject::from_iter(reduced))
    }
}

/// Finds the first resource summary object in `body`, using the resource name and locals
/// holding floored measurements.
pub(super) fn reduction<'a>(
    script: Script<'a>,
    body: &FunctionBody<'a>,
) -> Option<Vec<(String, Measure)>> {
    let mut measured: Vec<(Binding, Measure)> = Vec::new();
    let mut built: Vec<BuiltObject> = Vec::new();
    for assignment in expression::assignments(body) {
        if let AssignmentTarget::AssignmentTargetIdentifier(local) = &assignment.left
            && let Some(measure) = floored(script, &assignment.right)
        {
            measured.push((script.binding(local), measure));
        } else {
            expression::track(script, &mut built, assignment);
        }
    }
    built
        .iter()
        .find_map(|object| reduced_fields(script, &object.fields, &measured))
}

/// Recognizes a reduced entry when it has enough fields, includes the resource name, and uses
/// only properties of the entry itself or locals listed in `measured`.
fn reduced_fields<'a>(
    script: Script<'a>,
    fields: &[ObjectField<'_, 'a>],
    measured: &[(Binding<'a>, Measure)],
) -> Option<Vec<(String, Measure)>> {
    let mut reduced = Vec::with_capacity(fields.len());
    for field in fields {
        let measure = match field.value {
            Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
            | Expression::PrivateFieldExpression(_) => {
                match ast::member_str(field.value.to_member_expression())? {
                    "name" => Measure::Name,
                    "startTime" => Measure::Start,
                    "requestStart" => Measure::RequestStart,
                    "responseStart" => Measure::ResponseStart,
                    "responseEnd" => Measure::ResponseEnd,
                    "duration" => Measure::ExactDuration,
                    "transferSize" => Measure::Transfer,
                    "encodedBodySize" => Measure::Body,
                    _ => return None,
                }
            }
            Expression::Identifier(ident) => {
                let local = script.binding(ident);
                let (_, measure) = measured.iter().rfind(|(measured, _)| *measured == local)?;
                *measure
            }
            _ => return None,
        };
        reduced.push((field.key.to_owned(), measure));
    }
    let names_the_resource = reduced.iter().any(|(_, measure)| *measure == Measure::Name);
    (names_the_resource && reduced.len() >= 4).then_some(reduced)
}

/// `Math.floor(entry.a - entry.b)` or `Math.floor(entry.a)`.
fn floored(script: Script<'_>, expression: &Expression<'_>) -> Option<Measure> {
    let Expression::CallExpression(call) = expression else {
        return None;
    };
    let member = call.callee.as_member_expression()?;
    if !script.is_method_of(member, "Math", "floor") {
        return None;
    }
    fn attribute<'a>(expression: &Expression<'a>) -> Option<&'a str> {
        ast::ident_property(expression.as_member_expression()?)
    }
    match call.arguments.first()?.as_expression()? {
        Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Subtraction => {
            match (attribute(&binary.left)?, attribute(&binary.right)?) {
                ("responseEnd", "responseStart") => Some(Measure::Response),
                ("responseStart", "requestStart") => Some(Measure::Request),
                _ => None,
            }
        }
        single => match attribute(single)? {
            "duration" => Some(Measure::Duration),
            "transferSize" => Some(Measure::Transfer),
            "encodedBodySize" => Some(Measure::Body),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use oxc::ast::ast::Statement;

    use super::*;
    use crate::js::ast::ParsedScript;
    use crate::performance_clock::Resolution;
    use crate::resource_timing::{LoadTiming, NavigationReporting, Phases, Reporting, Timeline};

    /// iOS Safari reported a 137 ms navigation as 124 ms receiving the response and no time
    /// waiting for it: the document's last byte arrived at 124 ms and its load event ended 13 ms
    /// later.
    #[test]
    fn navigations_split_into_the_browsers_phases() {
        let timing = ResourceTiming {
            option: "t".into(),
            fields: vec![
                ("n".into(), Measure::Name),
                ("r".into(), Measure::Response),
                ("q".into(), Measure::Request),
                ("d".into(), Measure::Duration),
                ("t".into(), Measure::Transfer),
                ("b".into(), Measure::Body),
                ("s".into(), Measure::RequestStart),
                ("e".into(), Measure::ResponseEnd),
            ],
        };
        let document = LoadTiming {
            url: "u".into(),
            started_ms: 1_000_000,
            started_sub_ms: 0.0,
            duration_ms: 124.4,
            waiting_ms: 0.0,
            receiving_ms: 0.0,
            body_bytes: 1,
        };
        let reporting = |request, response, load_ms| Reporting {
            phases: Phases {
                request: 0.07,
                response: 0.04,
            },
            navigation: NavigationReporting {
                phases: Phases { request, response },
                load_ms,
            },
            request_lead_ms: 1.0,
            sizes_exposed: false,
        };
        let navigation = |reporting| {
            let timeline = Timeline::new(1_000_000, Resolution::WebKitMillisecond, reporting);
            timing.report(&timeline.navigation(&document))
        };
        assert_eq!(
            navigation(reporting(0.0, 1.0, 13.0)),
            json!({"n": "u", "r": 124.0, "q": 0.0, "d": 137.0, "t": 301, "b": 1, "s": 0.0,
                "e": 124.0})
        );
        // Chromium waits for most of the fetch and starts the request after connecting.
        assert_eq!(
            navigation(reporting(0.91, 0.037, 130.0)),
            json!({"n": "u", "r": 5.0, "q": 113.0, "d": 254.0, "t": 301, "b": 1, "s": 6.0,
                "e": 124.0})
        );
    }

    /// Builds from 2026-10-27 onward copy original timestamps rather than rounding down phase
    /// durations.
    #[test]
    fn summaries_may_copy_the_entrys_timestamps() {
        let parsed = ParsedScript::parse(
            "t.js",
            "function f(e) { var r; r = { a: e.name, b: e.startTime, c: e.requestStart, \
             d: e.responseStart, g: e.responseEnd, h: e.duration, i: e.transferSize, \
             j: e.encodedBodySize }; list.push(r); }",
        )
        .unwrap();
        let script = parsed.script();
        let Statement::FunctionDeclaration(function) = &script.program.body[0] else {
            panic!("not a function declaration");
        };
        let fields = reduction(script, function.body.as_ref().unwrap()).unwrap();
        let measures: Vec<Measure> = fields.iter().map(|(_, measure)| *measure).collect();
        assert_eq!(
            measures,
            [
                Measure::Name,
                Measure::Start,
                Measure::RequestStart,
                Measure::ResponseStart,
                Measure::ResponseEnd,
                Measure::ExactDuration,
                Measure::Transfer,
                Measure::Body,
            ]
        );
        let timing = ResourceTiming {
            option: "t".into(),
            fields,
        };
        let entry = Entry {
            name: "u",
            start: 10.0,
            measured: ResourceMeasurement {
                duration: 100.0,
                request: 60.0,
                response: 5.0,
                transfer_size: 1300,
                body_size: 1000,
            },
        };
        assert_eq!(
            timing.reduce(&entry),
            json!({"a": "u", "b": 10.0, "c": 45.0, "d": 105.0, "g": 110.0, "h": 100.0,
                "i": 1300, "j": 1000})
        );
    }
}
