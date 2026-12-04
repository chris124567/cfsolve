//! Reference probe strings and names used by recognizers and stored answers.
//!
//! Builds randomize fields, states, and options; [`super::vocabulary`] translates session names
//! to this reference. This module declares all reference names used by the crate. Tests check
//! them against their probe families so regenerating `reference.json` exposes stale
//! declarations.

use std::sync::LazyLock;

use serde::Deserialize;
use sha2::Sha256;

/// The reference build: each probe's collection strings, in program order.
#[derive(Deserialize)]
pub(crate) struct Reference {
    pub probes: Vec<Vec<String>>,
    /// Reference-text identifier used by stored answers.
    #[serde(skip)]
    pub digest: String,
}

/// The embedded reference build, parsed once.
pub(crate) static REFERENCE: LazyLock<Reference> = LazyLock::new(|| {
    use sha2::Digest;

    let text = include_str!("reference.json");
    let mut reference: Reference =
        serde_json::from_str(text).expect("the embedded reference is valid JSON");
    reference.digest = format!("{:x}", Sha256::digest(text))[..16].to_owned();
    reference
});

/// The challenge option (`_cf_chl_opt`) naming the platform segment of a probe's request path.
pub(crate) const PLATFORM_OPTION: &str = "_e8204967f61ff76e93cc1485";
/// The option holding the session's ray, which the worker fetch requests.
pub(crate) const RAY_OPTION: &str = "_dd4531cf7fe445c800b8b905";
/// The option holding the nonce the worker fetch requests.
pub(crate) const NONCE_OPTION: &str = "_6fe93e38720fc0222ecc5030";

/// Shared result field used by clock and private-token probes.
pub(crate) const SHARED_RESULT: &str = "_a2968aed5e1c1b399ee0ea67";

/// What the clock probe reports when its worker fails.
pub(crate) const CLOCK_FALLBACK: &str = "_ee8b13b657b637c5b64d1d70";

pub(crate) const DATES_TODAY: &str = "_a5ccf2181292aa47c7838d6f";
pub(crate) const DATES_OFFSET: &str = "_0473e79ee1faafba125e5e8d";
pub(crate) const DATES_ZONE: &str = "_e1285759c8c454f550d19aac";

pub(crate) const DOM_MUTATION_RESULT: &str = "_6204963b72ab9d443b45ee16";

// Environment and environment-audit names with session-specific replay patches.

/// The environment probe's `document.referrer`.
pub(crate) const ENVIRONMENT_REFERRER: &str = "_a8c5a84bbdc033441661eed5";
/// The audit's groups of readers, by the value they read.
pub(crate) const ENVIRONMENT_AUDIT_GROUPS: &str = "_936e3aa76381ed62bf6094dc";
/// The audit's measured values.
pub(crate) const ENVIRONMENT_AUDIT_VALUES: &str = "_ab4197de2227a62eabcabb4d";
/// Navigation decoded size minus a Server-Timing duration.
pub(crate) const ENVIRONMENT_AUDIT_REDUCTION: &str = "_778d6d0a88b5a6bcdbb3d6bf";
/// Navigation decoded size.
pub(crate) const ENVIRONMENT_AUDIT_DECODED: &str = "_d9076826e862eeddfaab0cc5";
/// Navigation encoded size.
pub(crate) const ENVIRONMENT_AUDIT_ENCODED: &str = "_0a86ce8c56c0f5ab01d4fc0c";
/// Whether the probe's frame supports touch events.
pub(crate) const ENVIRONMENT_AUDIT_TOUCH: &str = "_276fbb3284be2a2e61821846";
/// The probe frame's `isSecureContext` value.
pub(crate) const ENVIRONMENT_AUDIT_SECURE: &str = "_515885f2799d9dd148472ed1";
/// The value of `Notification.permission`.
pub(crate) const ENVIRONMENT_AUDIT_PERMISSION: &str = "_7ce46a49253ed7f4a58b8abe";

/// The isolation probe's results for blocked evaluation and cross-origin history writes.
pub(crate) const ISOLATION_FAILURE_FIELDS: [&str; 2] =
    ["_ed1ecf0a6ddc8756d8368af4", "_6c7fc0a9130871d3ec27b1d2"];
pub(crate) const STYLESHEETS_TEXT: &str = "_e2942e4eea5c213c61c91adb";
pub(crate) const STYLESHEETS_HASH: &str = "_b37593c353db544239ab419a";

pub(crate) const ERROR_MESSAGE_LENGTH_RESULT: &str = "_56db8b6df690628a266d6039";

pub(crate) const IMAGE_WIDTH: &str = "_aaa30c928b81070b03136de8";
pub(crate) const IMAGE_HEIGHT: &str = "_a01376d1d69c4fd48bf3625d";
pub(crate) const IMAGE_EFFECTIVE_TYPE: &str = "_8ddc55ae9280937be4522aa3";
pub(crate) const IMAGE_ONLINE: &str = "_0fe46eb350c15a86f52267dd";
pub(crate) const IMAGE_COMPLETE: &str = "_941dd71aaa6b4a342ee68343";
pub(crate) const IMAGE_NATURAL_WIDTH: &str = "_9cc81f24d8651b1c627fd58f";
pub(crate) const IMAGE_TIMESTAMP: &str = "_84a0191c4c6b8c7df7a194b4";
/// What the probe reports as both dimensions when the image fails to load.
pub(crate) const IMAGE_LOAD_ERROR: &str = "_0065a6c19fd85ae752c7c71d";
/// Dimension values reported before the image load finishes.
pub(crate) const IMAGE_PENDING: &str = "_8d6f8cdb0f1da210446cc503";
/// The key the probe's worker replies with when its deadline passes.
pub(crate) const IMAGE_WORKER_TIMEOUT: &str = "_837d7a9d920577ef96cb6471";
/// A name the probe shares with the other probes that await a promise.
pub(crate) const IMAGE_AWAITING: &str = "_9a4910571c17149a0f544536";

pub(crate) const MEDIA_STATE: &str = "_729d745a8f61a2376b3f000c";
pub(crate) const MEDIA_CODECS: &str = "_15087200440e6b800b8fd3b1";
pub(crate) const MEDIA_CANDIDATES: &str = "_374bd1bdef4cbf7f7fcb5a55";
pub(crate) const MEDIA_SDP: &str = "_179367b8ba42de90e9acab7e";
pub(crate) const MEDIA_SUPPORT: &str = "_6e0c21994e3804c9fec4e73c";
pub(crate) const MEDIA_ICE_STATE: &str = "_c9187f723c173869e838306d";
pub(crate) const MEDIA_UNAVAILABLE: &str = "_c6400a541f88b875a4a03592";
pub(crate) const MEDIA_CANDIDATE: &str = "_d142d0ba743e46128c57b31a";
pub(crate) const MEDIA_CANDIDATE_TIME: &str = "_d7a4633f175dc57cd6271818";
pub(crate) const MEDIA_DATA_CHANNEL: &str = "_a1a11412a9a8e0be81ab0d9d";
pub(crate) const MEDIA_REUSED: &str = "_726c9d41bf1c0e7774fa6e2b";
pub(crate) const MEDIA_PRIOR_COUNT: &str = "_f6943ca403c2632917e14a89";
pub(crate) const MEDIA_FIRST_CANDIDATE: &str = "_1baddbc1aca7af88f4b1f3ea";
pub(crate) const MEDIA_ELAPSED: &str = "_0ca9c90a00512f4d9623dce9";
pub(crate) const MEDIA_CHANNEL_ERROR: &str = "_57d3a016ae421cc663d55f96";
pub(crate) const MEDIA_SEED_OFFER_ERROR: &str = "_0c4299ecfc01d4ef9141cc18";
pub(crate) const MEDIA_SEED_GATHER_ERROR: &str = "_4ba8ae24d52e538faa798d95";

/// Recognition recovers the network information probe's output names from the probe itself.
#[cfg(test)]
pub(crate) const NETWORK_INFORMATION_OUTPUTS: [&str; 6] = [
    "_a3a048f52c3c164a96fe093f",
    "_dbbfcd6f0e2d69ab25ddc049",
    "_a123bdc556e45d9049ffcede",
    "_8ed38d09c1801a611f46a2a8",
    "_066e91978f7e0f24f38111f5",
    "_6fb2e68900b12a654744971e",
];

pub(crate) const PRIVATE_TOKEN_ELAPSED: &str = "_8e785d75857f802d5021c214";
pub(crate) const PRIVATE_TOKEN_ERROR: &str = "_252a1d0db3c75e0c6e7b5df8";
pub(crate) const PRIVATE_TOKEN_TOKEN: &str = "_77559ada0dad748f27cb1b18";
pub(crate) const PRIVATE_TOKEN_TIMESTAMP: &str = "_c7639c2c7d9567713fd50680";
/// The error the probe reports when its worker reaches its deadline.
pub(crate) const PRIVATE_TOKEN_TIMEOUT_ERROR: &str = "_98ecd4b57fc568c903eff48f";
/// The flag every reply of the probe's worker sets.
pub(crate) const PRIVATE_TOKEN_WORKER_REPLIED: &str = "_87f14a85616cc9e41d120358";
/// The reply field holding the worker fetch error.
pub(crate) const PRIVATE_TOKEN_WORKER_ERROR: &str = "_88c24af38684564aab4ab651";

pub(crate) const WORKER_FETCH_STATUS: &str = "_27142c1140c97edc88efc5a6";
pub(crate) const WORKER_FETCH_TOKEN: &str = "_4d5be89971ddd4163c94a7b1";

pub(crate) const WORKER_NAVIGATOR_INDICATOR: &str = "_0908d67e8f52b6a370e67c3a";
pub(crate) const WORKER_NAVIGATOR_RESULT: &str = "_3e63b6ac4e467bc8abd6f0c4";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage2::registry::Kind;

    #[test]
    fn every_name_is_in_its_familys_reference_probes() {
        let mut names = vec![
            (Kind::ClockResolution, SHARED_RESULT),
            (Kind::ClockResolution, CLOCK_FALLBACK),
            (Kind::DateParsingOffsets, DATES_TODAY),
            (Kind::DateParsingOffsets, DATES_OFFSET),
            (Kind::DateParsingOffsets, DATES_ZONE),
            (Kind::DomMutation, DOM_MUTATION_RESULT),
            (Kind::Environment, ENVIRONMENT_REFERRER),
            (Kind::Stylesheets, STYLESHEETS_TEXT),
            (Kind::Stylesheets, STYLESHEETS_HASH),
            (Kind::EnvironmentAudit, ENVIRONMENT_AUDIT_GROUPS),
            (Kind::EnvironmentAudit, ENVIRONMENT_AUDIT_VALUES),
            (Kind::EnvironmentAudit, ENVIRONMENT_AUDIT_REDUCTION),
            (Kind::EnvironmentAudit, ENVIRONMENT_AUDIT_DECODED),
            (Kind::EnvironmentAudit, ENVIRONMENT_AUDIT_ENCODED),
            (Kind::EnvironmentAudit, ENVIRONMENT_AUDIT_TOUCH),
            (Kind::EnvironmentAudit, ENVIRONMENT_AUDIT_SECURE),
            (Kind::EnvironmentAudit, ENVIRONMENT_AUDIT_PERMISSION),
            (Kind::ErrorMessageLength, ERROR_MESSAGE_LENGTH_RESULT),
            (Kind::Image, PLATFORM_OPTION),
            (Kind::Image, IMAGE_WIDTH),
            (Kind::Image, IMAGE_HEIGHT),
            (Kind::Image, IMAGE_EFFECTIVE_TYPE),
            (Kind::Image, IMAGE_ONLINE),
            (Kind::Image, IMAGE_COMPLETE),
            (Kind::Image, IMAGE_NATURAL_WIDTH),
            (Kind::Image, IMAGE_TIMESTAMP),
            (Kind::Image, IMAGE_LOAD_ERROR),
            (Kind::Image, IMAGE_PENDING),
            (Kind::Image, IMAGE_WORKER_TIMEOUT),
            (Kind::Image, IMAGE_AWAITING),
            (Kind::Media, MEDIA_STATE),
            (Kind::Media, MEDIA_CODECS),
            (Kind::Media, MEDIA_CANDIDATES),
            (Kind::Media, MEDIA_SDP),
            (Kind::Media, MEDIA_SUPPORT),
            (Kind::Media, MEDIA_ICE_STATE),
            (Kind::Media, MEDIA_UNAVAILABLE),
            (Kind::Media, MEDIA_CANDIDATE),
            (Kind::Media, MEDIA_CANDIDATE_TIME),
            (Kind::Media, MEDIA_DATA_CHANNEL),
            (Kind::Media, MEDIA_REUSED),
            (Kind::Media, MEDIA_PRIOR_COUNT),
            (Kind::Media, MEDIA_FIRST_CANDIDATE),
            (Kind::Media, MEDIA_ELAPSED),
            (Kind::Media, MEDIA_CHANNEL_ERROR),
            (Kind::Media, MEDIA_SEED_OFFER_ERROR),
            (Kind::Media, MEDIA_SEED_GATHER_ERROR),
            (Kind::PrivateToken, PLATFORM_OPTION),
            (Kind::PrivateToken, SHARED_RESULT),
            (Kind::PrivateToken, PRIVATE_TOKEN_ELAPSED),
            (Kind::PrivateToken, PRIVATE_TOKEN_ERROR),
            (Kind::PrivateToken, PRIVATE_TOKEN_TOKEN),
            (Kind::PrivateToken, PRIVATE_TOKEN_TIMESTAMP),
            (Kind::PrivateToken, PRIVATE_TOKEN_TIMEOUT_ERROR),
            (Kind::PrivateToken, PRIVATE_TOKEN_WORKER_REPLIED),
            (Kind::PrivateToken, PRIVATE_TOKEN_WORKER_ERROR),
            (Kind::WorkerFetch, PLATFORM_OPTION),
            (Kind::WorkerFetch, RAY_OPTION),
            (Kind::WorkerFetch, NONCE_OPTION),
            (Kind::WorkerFetch, WORKER_FETCH_STATUS),
            (Kind::WorkerFetch, WORKER_FETCH_TOKEN),
            (Kind::WorkerNavigator, WORKER_NAVIGATOR_INDICATOR),
            (Kind::WorkerNavigator, WORKER_NAVIGATOR_RESULT),
        ];
        names.extend(NETWORK_INFORMATION_OUTPUTS.map(|name| (Kind::NetworkInformation, name)));
        for (kind, name) in names {
            for &reference in kind.references() {
                assert!(
                    REFERENCE.probes[reference - 1]
                        .iter()
                        .any(|text| text == name),
                    "reference probe {reference} ({kind}) has no {name}: update the name to the \
                     reference build's"
                );
            }
        }
    }
}
