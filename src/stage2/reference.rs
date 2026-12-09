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
pub(crate) const PLATFORM_OPTION: &str = "_ee1c6c0df0590cee52fa46fc";
/// The option holding the session's ray, which the worker fetch requests.
pub(crate) const RAY_OPTION: &str = "_20ce444cb9a1a9a908dfac33";
/// The option holding the nonce the worker fetch requests.
pub(crate) const NONCE_OPTION: &str = "_2454ea6b7c2229518801e0ea";

/// Shared result field used by clock and private-token probes.
pub(crate) const SHARED_RESULT: &str = "_815bfea490be4a51b658f4ea";

/// What the clock probe reports when its worker fails.
pub(crate) const CLOCK_FALLBACK: &str = "_b0e8c307d128bc4b6648f186";

pub(crate) const DATES_TODAY: &str = "_3fb0151e3d8eb345b03305f1";
pub(crate) const DATES_OFFSET: &str = "_d66c32b25785aeb8163919e2";
pub(crate) const DATES_ZONE: &str = "_6ef1b1ed8065763cd721b71e";

pub(crate) const DOM_MUTATION_RESULT: &str = "_e9ffc9c8d8e703c447a5550e";

// Environment and environment-audit names with session-specific replay patches.

/// The environment probe's `document.referrer`.
pub(crate) const ENVIRONMENT_REFERRER: &str = "_6102c1d5b624509da6ce780c";
/// The audit's groups of readers, by the value they read.
pub(crate) const ENVIRONMENT_AUDIT_GROUPS: &str = "_a5158ba5ed5c4720b5a08644";
/// The audit's measured values.
pub(crate) const ENVIRONMENT_AUDIT_VALUES: &str = "_0f16c32c58c3963023436c07";
/// Navigation decoded size minus a Server-Timing duration.
pub(crate) const ENVIRONMENT_AUDIT_REDUCTION: &str = "_2095dd929e260ec6b7c98f09";
/// Navigation decoded size.
pub(crate) const ENVIRONMENT_AUDIT_DECODED: &str = "_ac6968497dd78cffbc668d60";
/// Navigation encoded size.
pub(crate) const ENVIRONMENT_AUDIT_ENCODED: &str = "_ea328aa3373ce5a149b597bf";
/// Whether the probe's frame supports touch events.
pub(crate) const ENVIRONMENT_AUDIT_TOUCH: &str = "_cba309ecd60c6180a4137cd3";
/// The probe frame's `isSecureContext` value.
pub(crate) const ENVIRONMENT_AUDIT_SECURE: &str = "_6836f44b158804c90d36f209";
/// The value of `Notification.permission`.
pub(crate) const ENVIRONMENT_AUDIT_PERMISSION: &str = "_a7f607190536e1fd7a462834";

/// The isolation probe's results for blocked evaluation and cross-origin history writes.
pub(crate) const ISOLATION_FAILURE_FIELDS: [&str; 2] =
    ["_40884206a7d7a7d0595ca58b", "_de1b69212689cce96d875593"];
pub(crate) const STYLESHEETS_TEXT: &str = "_3b4b6076c723388750400066";
pub(crate) const STYLESHEETS_HASH: &str = "_4e8c80a45395786fa33dcfa5";

pub(crate) const ERROR_MESSAGE_LENGTH_RESULT: &str = "_a82288c92f5a7cab0ff6cc4d";

pub(crate) const IMAGE_WIDTH: &str = "_a851504ed44460ec74e43d51";
pub(crate) const IMAGE_HEIGHT: &str = "_e06b3632b6c39abed5c416f7";
pub(crate) const IMAGE_EFFECTIVE_TYPE: &str = "_395be4e54100b78c3c5f8740";
pub(crate) const IMAGE_ONLINE: &str = "_25f7582d3d71e2e111ec6f83";
pub(crate) const IMAGE_COMPLETE: &str = "_aa221f3c1c2802afeecd96c3";
pub(crate) const IMAGE_NATURAL_WIDTH: &str = "_7a1dfc39661dd9635962a698";
pub(crate) const IMAGE_TIMESTAMP: &str = "_5b568d06de2cd5df53ee489c";
/// What the probe reports as both dimensions when the image fails to load.
pub(crate) const IMAGE_LOAD_ERROR: &str = "_f57ed1c1c108e0f457d2e5f1";
/// Dimension values reported before the image load finishes.
pub(crate) const IMAGE_PENDING: &str = "_1f79d4cbeb9b0a6578599f73";
/// The key the probe's worker replies with when its deadline passes.
pub(crate) const IMAGE_WORKER_TIMEOUT: &str = "_0bc7e7d5bbff649423910a9f";
/// A name the probe shares with the other probes that await a promise.
pub(crate) const IMAGE_AWAITING: &str = "_04189e7ea1d798d48a9b5701";

pub(crate) const MEDIA_STATE: &str = "_17c3f4244ac51af63498d705";
pub(crate) const MEDIA_CODECS: &str = "_66838f53b1037b90eb6ceb99";
pub(crate) const MEDIA_CANDIDATES: &str = "_fab3815a2fecc0995e4d60d5";
pub(crate) const MEDIA_SDP: &str = "_0614fbf5fd71292d24bb5330";
pub(crate) const MEDIA_SUPPORT: &str = "_0073ce10aa61a3b545af98f3";
pub(crate) const MEDIA_ICE_STATE: &str = "_63694c615e0d5c510e240c9b";
pub(crate) const MEDIA_UNAVAILABLE: &str = "_24b26749421ff5e3e6ffd804";
pub(crate) const MEDIA_CANDIDATE: &str = "_7d6b3da4f483c168616f8f56";
pub(crate) const MEDIA_CANDIDATE_TIME: &str = "_578290674f4a6031a6189b49";
pub(crate) const MEDIA_DATA_CHANNEL: &str = "_f0d7cd96976744335f7d91ca";
pub(crate) const MEDIA_REUSED: &str = "_6f3afe959b29e6db0b549259";
pub(crate) const MEDIA_PRIOR_COUNT: &str = "_018f902c8dd9552d82955bdb";
pub(crate) const MEDIA_FIRST_CANDIDATE: &str = "_87ad3ada0852c302a6a94cbc";
pub(crate) const MEDIA_ELAPSED: &str = "_4dcd94c2c0107c9446b6ae21";
pub(crate) const MEDIA_CHANNEL_ERROR: &str = "_6e5568dafe0dbdd33628a01f";
pub(crate) const MEDIA_SEED_OFFER_ERROR: &str = "_a2ecd17598bc81c72a95a195";
pub(crate) const MEDIA_SEED_GATHER_ERROR: &str = "_5bb11f317c0f812b676eee66";

/// Recognition recovers the network information probe's output names from the probe itself.
#[cfg(test)]
pub(crate) const NETWORK_INFORMATION_OUTPUTS: [&str; 6] = [
    "_4f27fb735a39da128120d395",
    "_a258664493ef75f9c2d284ef",
    "_f5b39bc0aaaf274d0477c6df",
    "_dc8b1affb74c25d4c1f7aad0",
    "_123ff0f71b12238c97f8e0e5",
    "_7e8f0d57ea5b858401407b9d",
];

pub(crate) const PRIVATE_TOKEN_ELAPSED: &str = "_cc3997052f5799dbec3e05bb";
pub(crate) const PRIVATE_TOKEN_ERROR: &str = "_913735744cbcf780470d071f";
pub(crate) const PRIVATE_TOKEN_TOKEN: &str = "_ad232f79ef2e3b6724409f00";
pub(crate) const PRIVATE_TOKEN_TIMESTAMP: &str = "_c314d694b0da0896a52eec21";
/// The error the probe reports when its worker reaches its deadline.
pub(crate) const PRIVATE_TOKEN_TIMEOUT_ERROR: &str = "_1a94dc09d152de25e933fd5a";
/// The flag every reply of the probe's worker sets.
pub(crate) const PRIVATE_TOKEN_WORKER_REPLIED: &str = "_081d948d0838dc8828e2c3a0";
/// The reply field holding the worker fetch error.
pub(crate) const PRIVATE_TOKEN_WORKER_ERROR: &str = "_a3f9b82a86209247b4136da9";

pub(crate) const WORKER_FETCH_STATUS: &str = "_ba63959c061bf3460ff57146";
pub(crate) const WORKER_FETCH_TOKEN: &str = "_cd47cccd8e992e60f4ff2c1c";

pub(crate) const WORKER_NAVIGATOR_INDICATOR: &str = "_e2bc908117235e5ee3901054";
pub(crate) const WORKER_NAVIGATOR_RESULT: &str = "_db5bbc9099918915f3bed585";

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
