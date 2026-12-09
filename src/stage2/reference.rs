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
pub(crate) const PLATFORM_OPTION: &str = "_69967acd6136acf42778a88e";
/// The option holding the session's ray, which the worker fetch requests.
pub(crate) const RAY_OPTION: &str = "_6926f282733b5d2c52b9f62a";
/// The option holding the nonce the worker fetch requests.
pub(crate) const NONCE_OPTION: &str = "_d21a74caac686e57d732ac9a";

/// Shared result field used by clock and private-token probes.
pub(crate) const SHARED_RESULT: &str = "_b74b827c87587b420202c158";

/// What the clock probe reports when its worker fails.
pub(crate) const CLOCK_FALLBACK: &str = "_037ae6da0d49e0d1f3e49252";

pub(crate) const DATES_TODAY: &str = "_67ba850f53c90a15973a8c94";
pub(crate) const DATES_OFFSET: &str = "_424bc2db3cbb919d7b104ce4";
pub(crate) const DATES_ZONE: &str = "_96fe5cf1449fb06edf0a1e89";
/// A new document's `lastModified`, the local time formatted `MM/DD/YYYY hh:mm:ss`.
pub(crate) const DATES_LAST_MODIFIED: &str = "_c608fec373b9690293e59fc1";
/// The probe's current `Date` in epoch milliseconds.
pub(crate) const DATES_NOW: &str = "_36c84af944d0e8dadc72c700";

pub(crate) const DOM_MUTATION_RESULT: &str = "_aac7cb2704d14b2b05fbd17d";

// Environment and environment-audit names with session-specific replay patches.

/// The environment probe's `document.referrer`.
pub(crate) const ENVIRONMENT_REFERRER: &str = "_debf2c25c37059dc35055aca";
/// The audit's groups of readers, by the value they read.
pub(crate) const ENVIRONMENT_AUDIT_GROUPS: &str = "_d519ada7d0702fb9350985af";
/// The audit's measured values.
pub(crate) const ENVIRONMENT_AUDIT_VALUES: &str = "_ec56ae994aa67aa7979b6220";
/// Navigation decoded size minus a Server-Timing duration.
pub(crate) const ENVIRONMENT_AUDIT_REDUCTION: &str = "_2dad0a73e407efb8c37cc743";
/// Navigation decoded size.
pub(crate) const ENVIRONMENT_AUDIT_DECODED: &str = "_2f2cc65278a5f3996e2a31f8";
/// Navigation encoded size.
pub(crate) const ENVIRONMENT_AUDIT_ENCODED: &str = "_1f5d2d272ea9f65ea5ee719f";
/// Whether the probe's frame supports touch events.
pub(crate) const ENVIRONMENT_AUDIT_TOUCH: &str = "_2ee296476bce6e2efca84ec9";
/// The probe frame's `isSecureContext` value.
pub(crate) const ENVIRONMENT_AUDIT_SECURE: &str = "_f1b3f4f8f4acaf94bd4c6c14";
/// The value of `Notification.permission`.
pub(crate) const ENVIRONMENT_AUDIT_PERMISSION: &str = "_2a3292ccf401d69d66e44a63";

/// The isolation probe's results for blocked evaluation and cross-origin history writes.
pub(crate) const ISOLATION_FAILURE_FIELDS: [&str; 2] =
    ["_ae028f7a976345c1d1121ccd", "_1df2c5fc9f71424e23f213d6"];
pub(crate) const STYLESHEETS_TEXT: &str = "_aea40acd49913f72a35563b5";
pub(crate) const STYLESHEETS_HASH: &str = "_b55f3537afd19615b0654f4c";

pub(crate) const ERROR_MESSAGE_LENGTH_RESULT: &str = "_27848b5acf043f3bb5418f5d";

pub(crate) const IMAGE_WIDTH: &str = "_fad4a0a5e207337ccfad84ba";
pub(crate) const IMAGE_HEIGHT: &str = "_0bf7bcb229e4db4b973acbfa";
pub(crate) const IMAGE_EFFECTIVE_TYPE: &str = "_1774fb120e3bde0ba1f07419";
pub(crate) const IMAGE_ONLINE: &str = "_5951cc9e60a9e2b118674133";
pub(crate) const IMAGE_COMPLETE: &str = "_fae63c7b54b35787cb81f3e0";
pub(crate) const IMAGE_NATURAL_WIDTH: &str = "_326b58a597c5c29135083865";
pub(crate) const IMAGE_TIMESTAMP: &str = "_7e6003728f3232390169cec7";
/// What the probe reports as both dimensions when the image fails to load.
pub(crate) const IMAGE_LOAD_ERROR: &str = "_5ff519dcb995c67d08fdb738";
/// Dimension values reported before the image load finishes.
pub(crate) const IMAGE_PENDING: &str = "_21697096faf7be34c0b7e3f8";
/// The key the probe's worker replies with when its deadline passes.
pub(crate) const IMAGE_WORKER_TIMEOUT: &str = "_25c59dc76a94e3fca9aa6ae7";
/// A name the probe shares with the other probes that await a promise.
pub(crate) const IMAGE_AWAITING: &str = "_2c4973978aa16c7800cc4d26";

pub(crate) const MEDIA_STATE: &str = "_49f588eb95a4ca3c92cabfc6";
pub(crate) const MEDIA_CODECS: &str = "_1de4968fe934b37ee7d02f76";
pub(crate) const MEDIA_CANDIDATES: &str = "_f7f8f4a0aa176e77161f11a7";
pub(crate) const MEDIA_SDP: &str = "_8dd3994d1444c58a30727c69";
pub(crate) const MEDIA_SUPPORT: &str = "_2ed14245f67222a1e0526481";
pub(crate) const MEDIA_ICE_STATE: &str = "_f0c847d798596628c796ee1f";
pub(crate) const MEDIA_UNAVAILABLE: &str = "_4db15326ecbacc38e487c442";
pub(crate) const MEDIA_CANDIDATE: &str = "_65198d5862eb36f5c3c9f105";
pub(crate) const MEDIA_CANDIDATE_TIME: &str = "_b3e6822f72d4831605ae12d1";
pub(crate) const MEDIA_DATA_CHANNEL: &str = "_920f594848ea72d01a769139";
pub(crate) const MEDIA_REUSED: &str = "_3e51c5954e9b12ac2529f444";
pub(crate) const MEDIA_PRIOR_COUNT: &str = "_097b7e9990b7dab94f628937";
pub(crate) const MEDIA_FIRST_CANDIDATE: &str = "_83b22e40aa56ce081465729b";
pub(crate) const MEDIA_ELAPSED: &str = "_8460cc51fb1612e99fedec01";
pub(crate) const MEDIA_CHANNEL_ERROR: &str = "_de0b67380adafecc5b20d680";
pub(crate) const MEDIA_SEED_OFFER_ERROR: &str = "_13a6e9ca49da1d1fafedb726";
pub(crate) const MEDIA_SEED_GATHER_ERROR: &str = "_1255193c21e65087611dc313";

/// Recognition recovers the network information probe's output names from the probe itself.
#[cfg(test)]
pub(crate) const NETWORK_INFORMATION_OUTPUTS: [&str; 6] = [
    "_db1723dd07f85422712a31c4",
    "_d42e56c223afd534dc59bb51",
    "_0e841444ebd06e0576b43133",
    "_e68d4cfe10fb94c36659686e",
    "_c9274c8af78671e1fa3130c1",
    "_1cd33935b788418e7f73357f",
];

pub(crate) const PRIVATE_TOKEN_ELAPSED: &str = "_7d43ac7a04646a6b1d827d37";
pub(crate) const PRIVATE_TOKEN_ERROR: &str = "_1b6dbacfa6f77c9d5f6e9f1b";
pub(crate) const PRIVATE_TOKEN_TOKEN: &str = "_7d6c5a045712a48304116454";
pub(crate) const PRIVATE_TOKEN_TIMESTAMP: &str = "_12dcffb629d53b9066a28d0f";
/// The error the probe reports when its worker reaches its deadline.
pub(crate) const PRIVATE_TOKEN_TIMEOUT_ERROR: &str = "_814261208300830ea2f2306c";
/// The flag every reply of the probe's worker sets.
pub(crate) const PRIVATE_TOKEN_WORKER_REPLIED: &str = "_4f6406d2e3952622079ae992";
/// The reply field holding the worker fetch error.
pub(crate) const PRIVATE_TOKEN_WORKER_ERROR: &str = "_20a027ac54e2d2c6e0ca0516";

pub(crate) const WORKER_FETCH_STATUS: &str = "_95db1aa2fcfd42e558cbdf23";
pub(crate) const WORKER_FETCH_TOKEN: &str = "_e4cc23f4279b18a142938fba";

pub(crate) const WORKER_NAVIGATOR_INDICATOR: &str = "_7b5750c8dd22692d10425551";
pub(crate) const WORKER_NAVIGATOR_RESULT: &str = "_bdad5e67613cfc9abd714055";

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
            (Kind::DateParsingOffsets, DATES_LAST_MODIFIED),
            (Kind::DateParsingOffsets, DATES_NOW),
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
