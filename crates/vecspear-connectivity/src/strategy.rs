//! Conservative adaptive connectivity strategy.
//!
//! The strategy is a pure decision function over evidence: an optional NAT
//! profile (with its age), bounded punch history and the candidate address
//! families that exist. It never opens a socket and never treats a NAT
//! classification as a reachability guarantee.
//!
//! Defaults are the Round 12 behavior: 100 ms probe interval, 50 probes per
//! candidate, all targets per round and IPv6 first when both families exist.
//! Known permissive NAT evidence shortens the interval; known restrictive
//! evidence lengthens it and lowers the probe cap. Weak, stale, unsupported or
//! failed evidence changes nothing. Every value stays inside explicit bounds.

use std::time::Duration;

use crate::nat::{Confidence, NatFiltering, NatMapping, NatProfile, Observation};
use crate::observability::AddressFamily;

/// Default maximum age of a NAT profile used for a decision.
pub const DEFAULT_MAX_PROFILE_AGE: Duration = Duration::from_secs(300);
/// Maximum accepted profile age.
pub const MAX_PROFILE_AGE: Duration = Duration::from_secs(3600);
/// Default punch probe interval.
pub const DEFAULT_PUNCH_INTERVAL: Duration = Duration::from_millis(100);
/// Smallest accepted punch interval.
pub const MIN_PUNCH_INTERVAL: Duration = Duration::from_millis(25);
/// Largest accepted punch interval.
pub const MAX_PUNCH_INTERVAL: Duration = Duration::from_millis(500);
/// Default probe cap per candidate.
pub const DEFAULT_MAX_PROBES: u32 = 50;
/// Smallest accepted probe cap.
pub const MIN_PROBES: u32 = 5;
/// Largest accepted probe cap.
pub const MAX_PROBES: u32 = 50;
/// Attempts needed before success-rate evidence is used.
pub const MIN_METRIC_ATTEMPTS: u64 = 4;

/// Which address family to try first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FamilyPreference {
    /// IPv6 first, bounded IPv4 fallback allowed.
    Ipv6First,
    /// IPv4 first.
    Ipv4First,
    /// Only IPv6 candidates exist.
    Ipv6Only,
    /// Only IPv4 candidates exist.
    Ipv4Only,
}

impl FamilyPreference {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv6First => "ipv6-first",
            Self::Ipv4First => "ipv4-first",
            Self::Ipv6Only => "ipv6-only",
            Self::Ipv4Only => "ipv4-only",
        }
    }
}

/// Ordered families for one bounded attempt plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FamilyPlan {
    order: [AddressFamily; 2],
    len: usize,
}

impl FamilyPlan {
    /// Ordered families to attempt.
    pub fn as_slice(&self) -> &[AddressFamily] {
        &self.order[..self.len]
    }

    /// Whether an IPv4 fallback follows an IPv6 first attempt.
    pub fn has_fallback(&self) -> bool {
        self.len == 2
    }
}

/// Why the family order was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FamilyReason {
    /// Both families exist and IPv6 is preferred by default.
    Ipv6Preferred,
    /// Both families exist but observed IPv6 failures favor IPv4 first.
    Ipv6ObservedFailure,
    /// Only IPv6 candidates exist.
    OnlyIpv6,
    /// Only IPv4 candidates exist.
    OnlyIpv4,
    /// The caller disabled IPv6 preference.
    Ipv4PreferredByConfig,
}

impl FamilyReason {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv6Preferred => "ipv6-preferred",
            Self::Ipv6ObservedFailure => "ipv6-observed-failure",
            Self::OnlyIpv6 => "only-ipv6",
            Self::OnlyIpv4 => "only-ipv4",
            Self::Ipv4PreferredByConfig => "ipv4-preferred-by-config",
        }
    }
}

/// Family plan plus its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FamilySelection {
    /// Ordered bounded plan.
    pub plan: FamilyPlan,
    /// Why it was chosen.
    pub reason: FamilyReason,
}

fn family_plan(order: &[AddressFamily]) -> FamilyPlan {
    let mut families = [AddressFamily::Ipv4; 2];
    let len = order.len().min(2);
    families[..len].copy_from_slice(&order[..len]);
    FamilyPlan {
        order: families,
        len,
    }
}

/// Order the address families to attempt.
///
/// `has_ipv6` and `has_ipv4` describe usable peer candidates. `preference`
/// comes from [`decide`]; the result is at most two families, so a caller can
/// bound work to one IPv6 attempt and one IPv4 fallback.
pub fn plan_families(
    has_ipv6: bool,
    has_ipv4: bool,
    preference: FamilyPreference,
) -> FamilySelection {
    match (has_ipv6, has_ipv4) {
        (true, false) => FamilySelection {
            plan: family_plan(&[AddressFamily::Ipv6]),
            reason: FamilyReason::OnlyIpv6,
        },
        (false, true) => FamilySelection {
            plan: family_plan(&[AddressFamily::Ipv4]),
            reason: FamilyReason::OnlyIpv4,
        },
        (true, true) => match preference {
            FamilyPreference::Ipv4First | FamilyPreference::Ipv4Only => FamilySelection {
                plan: family_plan(&[AddressFamily::Ipv4, AddressFamily::Ipv6]),
                reason: if preference == FamilyPreference::Ipv4First {
                    FamilyReason::Ipv6ObservedFailure
                } else {
                    FamilyReason::Ipv4PreferredByConfig
                },
            },
            FamilyPreference::Ipv6First | FamilyPreference::Ipv6Only => FamilySelection {
                plan: family_plan(&[AddressFamily::Ipv6, AddressFamily::Ipv4]),
                reason: FamilyReason::Ipv6Preferred,
            },
        },
        (false, false) => FamilySelection {
            plan: family_plan(&[]),
            reason: FamilyReason::OnlyIpv4,
        },
    }
}

/// Profile state used by a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileStatus {
    /// No profile was supplied.
    Absent,
    /// Fresh profile with at least one measured behavior.
    Fresh,
    /// Older than the configured maximum.
    Stale,
    /// Present but no behavior was decided.
    Inconclusive,
    /// Present but a required server capability was missing.
    Unsupported,
    /// Present but the probes failed.
    Failed,
}

impl ProfileStatus {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Inconclusive => "inconclusive",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }

    /// Whether the profile may influence a decision.
    pub fn is_usable(self) -> bool {
        self == Self::Fresh
    }
}

/// Primary reason for a strategy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrategyReason {
    /// No usable evidence; Round 12 defaults apply.
    Default,
    /// The profile was too old.
    ProfileStale,
    /// The profile was inconclusive.
    ProfileInconclusive,
    /// The profile was unsupported.
    ProfileUnsupported,
    /// The profile failed.
    ProfileFailed,
    /// The profile looked permissive (endpoint-independent mapping or
    /// filtering).
    ProfilePermissive,
    /// The profile looked restrictive (address-and-port-dependent mapping or
    /// filtering).
    ProfileRestrictive,
    /// Recent punch attempts had a low success rate.
    MetricsLowSuccess,
    /// Recent punch attempts had a high success rate.
    MetricsHighSuccess,
    /// IPv6 attempts were observed to fail while IPv4 had successes.
    MetricsIpv6Failure,
    /// Only IPv6 candidates exist.
    OnlyIpv6,
    /// Only IPv4 candidates exist.
    OnlyIpv4,
}

impl StrategyReason {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::ProfileStale => "profile-stale",
            Self::ProfileInconclusive => "profile-inconclusive",
            Self::ProfileUnsupported => "profile-unsupported",
            Self::ProfileFailed => "profile-failed",
            Self::ProfilePermissive => "profile-permissive",
            Self::ProfileRestrictive => "profile-restrictive",
            Self::MetricsLowSuccess => "metrics-low-success",
            Self::MetricsHighSuccess => "metrics-high-success",
            Self::MetricsIpv6Failure => "metrics-ipv6-failure",
            Self::OnlyIpv6 => "only-ipv6",
            Self::OnlyIpv4 => "only-ipv4",
        }
    }
}

/// Bounded strategy configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveStrategyConfig {
    /// Whether profile and metric evidence may change defaults.
    pub enabled: bool,
    /// Maximum accepted profile age.
    pub max_profile_age: Duration,
    /// Prefer IPv6 when both families exist.
    pub ipv6_first: bool,
    /// Neutral punch interval.
    pub base_punch_interval: Duration,
    /// Floor for any adaptation.
    pub min_punch_interval: Duration,
    /// Ceiling for any adaptation.
    pub max_punch_interval: Duration,
    /// Neutral probe cap per candidate.
    pub base_max_probes: u32,
    /// Floor for any adaptation.
    pub min_probes: u32,
    /// Ceiling for any adaptation.
    pub max_probes: u32,
}

impl Default for AdaptiveStrategyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_profile_age: DEFAULT_MAX_PROFILE_AGE,
            ipv6_first: true,
            base_punch_interval: DEFAULT_PUNCH_INTERVAL,
            min_punch_interval: MIN_PUNCH_INTERVAL,
            max_punch_interval: MAX_PUNCH_INTERVAL,
            base_max_probes: DEFAULT_MAX_PROBES,
            min_probes: MIN_PROBES,
            max_probes: MAX_PROBES,
        }
    }
}

impl AdaptiveStrategyConfig {
    /// Reject unbounded or inverted settings.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_profile_age.is_zero() || self.max_profile_age > MAX_PROFILE_AGE {
            return Err("max profile age out of bounds");
        }
        if self.min_punch_interval < MIN_PUNCH_INTERVAL
            || self.max_punch_interval > MAX_PUNCH_INTERVAL
            || self.min_punch_interval > self.base_punch_interval
            || self.base_punch_interval > self.max_punch_interval
        {
            return Err("punch interval bounds are invalid");
        }
        if self.min_probes < MIN_PROBES
            || self.max_probes > MAX_PROBES
            || self.min_probes > self.base_max_probes
            || self.base_max_probes > self.max_probes
        {
            return Err("probe bounds are invalid");
        }
        Ok(())
    }
}

/// Evidence supplied to [`decide`].
#[derive(Debug, Clone, Copy)]
pub struct StrategyEvidence<'a> {
    /// NAT profile, if one was measured.
    pub profile: Option<&'a NatProfile>,
    /// Age of the profile at decision time.
    pub profile_age: Option<Duration>,
    /// Finished punch attempts.
    pub punch_attempts: u64,
    /// Successful punch attempts.
    pub punch_successes: u64,
    /// IPv6 punch attempts.
    pub ipv6_attempts: u64,
    /// IPv6 punch successes.
    pub ipv6_successes: u64,
    /// IPv4 punch attempts.
    pub ipv4_attempts: u64,
    /// IPv4 punch successes.
    pub ipv4_successes: u64,
    /// Whether the peer has at least one IPv6 candidate.
    pub has_ipv6: bool,
    /// Whether the peer has at least one IPv4 candidate.
    pub has_ipv4: bool,
}

impl<'a> StrategyEvidence<'a> {
    /// Evidence with no profile and no history.
    pub fn new(has_ipv6: bool, has_ipv4: bool) -> Self {
        Self {
            profile: None,
            profile_age: None,
            punch_attempts: 0,
            punch_successes: 0,
            ipv6_attempts: 0,
            ipv6_successes: 0,
            ipv4_attempts: 0,
            ipv4_successes: 0,
            has_ipv6,
            has_ipv4,
        }
    }

    fn punch_permille(&self) -> Option<u32> {
        if self.punch_attempts < MIN_METRIC_ATTEMPTS {
            return None;
        }
        Some(((self.punch_successes.saturating_mul(1000)) / self.punch_attempts).min(1000) as u32)
    }
}

/// Result of one strategy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrategyDecision {
    /// Profile state that was used.
    pub profile_status: ProfileStatus,
    /// Measured mapping behavior, if any.
    pub mapping: Option<NatMapping>,
    /// Measured filtering behavior, if any.
    pub filtering: Option<NatFiltering>,
    /// Profile confidence, if a profile was supplied.
    pub confidence: Option<Confidence>,
    /// Probe interval to apply.
    pub punch_interval: Duration,
    /// Probe cap per candidate to apply.
    pub max_probes_per_candidate: u32,
    /// Family preference to apply.
    pub family_preference: FamilyPreference,
    /// Primary decision reason.
    pub reason: StrategyReason,
}

/// Classify a NAT profile for strategy use.
///
/// A profile without a known age is treated as stale, not fresh: the caller
/// must prove when it was observed.
pub fn profile_status(
    profile: Option<&NatProfile>,
    age: Option<Duration>,
    max_age: Duration,
) -> ProfileStatus {
    let Some(profile) = profile else {
        return ProfileStatus::Absent;
    };
    if age.is_none_or(|age| age > max_age) {
        return ProfileStatus::Stale;
    }
    let has_known = profile.mapping.known().is_some() || profile.filtering.known().is_some();
    if has_known {
        return ProfileStatus::Fresh;
    }
    let unsupported = matches!(profile.mapping, Observation::Unsupported(_))
        || matches!(profile.filtering, Observation::Unsupported(_));
    if unsupported {
        return ProfileStatus::Unsupported;
    }
    let failed = matches!(profile.mapping, Observation::Failed(_))
        || matches!(profile.filtering, Observation::Failed(_));
    if failed {
        return ProfileStatus::Failed;
    }
    ProfileStatus::Inconclusive
}

/// Decide a bounded punch and family strategy.
///
/// The function is pure and deterministic. Weak evidence returns the default
/// strategy, never a stronger claim.
pub fn decide(
    evidence: &StrategyEvidence<'_>,
    config: &AdaptiveStrategyConfig,
) -> StrategyDecision {
    let status = profile_status(
        evidence.profile,
        evidence.profile_age,
        config.max_profile_age,
    );
    let (mapping, filtering, confidence) = match evidence.profile {
        Some(profile) => (
            profile.mapping.known().copied(),
            profile.filtering.known().copied(),
            Some(profile.confidence),
        ),
        None => (None, None, None),
    };

    // Family preference: availability first, then observed IPv6 failures, then
    // configuration.
    let (family_preference, mut reason) = if !evidence.has_ipv6 && !evidence.has_ipv4 {
        (FamilyPreference::Ipv4Only, StrategyReason::Default)
    } else if !evidence.has_ipv4 {
        (FamilyPreference::Ipv6Only, StrategyReason::OnlyIpv6)
    } else if !evidence.has_ipv6 {
        (FamilyPreference::Ipv4Only, StrategyReason::OnlyIpv4)
    } else if evidence.ipv6_attempts >= MIN_METRIC_ATTEMPTS
        && evidence.ipv6_successes == 0
        && evidence.ipv4_successes > 0
    {
        (
            FamilyPreference::Ipv4First,
            StrategyReason::MetricsIpv6Failure,
        )
    } else if config.ipv6_first {
        (FamilyPreference::Ipv6First, StrategyReason::Default)
    } else {
        (FamilyPreference::Ipv4First, StrategyReason::Default)
    };

    let mut interval = config.base_punch_interval;
    let mut probes = config.base_max_probes;

    if config.enabled {
        match status {
            ProfileStatus::Fresh => {
                let permissive = matches!(mapping, Some(NatMapping::EndpointIndependent))
                    || matches!(filtering, Some(NatFiltering::EndpointIndependent));
                let restrictive = matches!(mapping, Some(NatMapping::AddressAndPortDependent))
                    || matches!(filtering, Some(NatFiltering::AddressAndPortDependent));
                if permissive && !restrictive {
                    interval = config.min_punch_interval;
                    reason = StrategyReason::ProfilePermissive;
                } else if restrictive {
                    interval = config.max_punch_interval;
                    probes = config.min_probes;
                    reason = StrategyReason::ProfileRestrictive;
                }
            }
            ProfileStatus::Stale => reason = StrategyReason::ProfileStale,
            ProfileStatus::Inconclusive => reason = StrategyReason::ProfileInconclusive,
            ProfileStatus::Unsupported => reason = StrategyReason::ProfileUnsupported,
            ProfileStatus::Failed => reason = StrategyReason::ProfileFailed,
            ProfileStatus::Absent => {}
        }

        if let Some(permille) = evidence.punch_permille() {
            if permille < 250 {
                interval = interval
                    .saturating_add(Duration::from_millis(50))
                    .min(config.max_punch_interval);
                probes = probes.saturating_sub(5).max(config.min_probes);
                reason = StrategyReason::MetricsLowSuccess;
            } else if permille >= 750 {
                interval = interval
                    .saturating_sub(Duration::from_millis(25))
                    .max(config.min_punch_interval);
                reason = StrategyReason::MetricsHighSuccess;
            }
        }
    }

    let interval = interval.clamp(config.min_punch_interval, config.max_punch_interval);
    let probes = probes.clamp(config.min_probes, config.max_probes);
    StrategyDecision {
        profile_status: status,
        mapping,
        filtering,
        confidence,
        punch_interval: interval,
        max_probes_per_candidate: probes,
        family_preference,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::{MessageIntegrity, UnknownReason};

    fn profile(
        mapping: Observation<NatMapping>,
        filtering: Observation<NatFiltering>,
        confidence: Confidence,
    ) -> NatProfile {
        NatProfile {
            mapping,
            filtering,
            lifetime: Observation::Unknown(UnknownReason::NotRequested),
            message_integrity: MessageIntegrity::NotPresent,
            confidence,
            observed_at_unix_ms: 1,
            servers_configured: 1,
            servers_answered: 1,
            change_request_supported: false,
            other_address_available: false,
        }
    }

    #[test]
    fn default_without_evidence_is_the_existing_behavior() {
        let config = AdaptiveStrategyConfig::default();
        let decision = decide(&StrategyEvidence::new(true, true), &config);
        assert_eq!(decision.profile_status, ProfileStatus::Absent);
        assert_eq!(decision.punch_interval, DEFAULT_PUNCH_INTERVAL);
        assert_eq!(decision.max_probes_per_candidate, DEFAULT_MAX_PROBES);
        assert_eq!(decision.family_preference, FamilyPreference::Ipv6First);
        assert_eq!(decision.reason, StrategyReason::Default);
    }

    #[test]
    fn permissive_profile_shortens_the_interval() {
        let config = AdaptiveStrategyConfig::default();
        let profile = profile(
            Observation::Known(NatMapping::EndpointIndependent),
            Observation::Known(NatFiltering::EndpointIndependent),
            Confidence::High,
        );
        let mut evidence = StrategyEvidence::new(true, true);
        evidence.profile = Some(&profile);
        evidence.profile_age = Some(Duration::from_secs(1));
        let decision = decide(&evidence, &config);
        assert_eq!(decision.profile_status, ProfileStatus::Fresh);
        assert_eq!(decision.punch_interval, MIN_PUNCH_INTERVAL);
        assert_eq!(decision.max_probes_per_candidate, DEFAULT_MAX_PROBES);
        assert_eq!(decision.reason, StrategyReason::ProfilePermissive);
    }

    #[test]
    fn restrictive_profile_slows_down_and_reduces_probes() {
        let config = AdaptiveStrategyConfig::default();
        let profile = profile(
            Observation::Known(NatMapping::AddressAndPortDependent),
            Observation::Known(NatFiltering::AddressAndPortDependent),
            Confidence::High,
        );
        let mut evidence = StrategyEvidence::new(true, true);
        evidence.profile = Some(&profile);
        evidence.profile_age = Some(Duration::from_secs(1));
        let decision = decide(&evidence, &config);
        assert_eq!(decision.punch_interval, MAX_PUNCH_INTERVAL);
        assert_eq!(decision.max_probes_per_candidate, MIN_PROBES);
        assert_eq!(decision.reason, StrategyReason::ProfileRestrictive);
    }

    #[test]
    fn mapping_only_evidence_is_still_used() {
        let config = AdaptiveStrategyConfig::default();
        let profile = profile(
            Observation::Known(NatMapping::AddressDependent),
            Observation::Unsupported(crate::nat::ServerCapability::ChangeRequest),
            Confidence::Medium,
        );
        let mut evidence = StrategyEvidence::new(true, true);
        evidence.profile = Some(&profile);
        evidence.profile_age = Some(Duration::from_secs(1));
        let decision = decide(&evidence, &config);
        assert_eq!(decision.profile_status, ProfileStatus::Fresh);
        assert_eq!(decision.punch_interval, DEFAULT_PUNCH_INTERVAL);
        assert_eq!(decision.reason, StrategyReason::Default);
    }

    #[test]
    fn weak_profiles_fall_back_to_defaults() {
        let config = AdaptiveStrategyConfig::default();
        let cases = [
            (
                profile(
                    Observation::Inconclusive(
                        crate::nat::InconclusiveReason::InsufficientObservations,
                    ),
                    Observation::Unknown(UnknownReason::NotRequested),
                    Confidence::Low,
                ),
                ProfileStatus::Inconclusive,
                StrategyReason::ProfileInconclusive,
            ),
            (
                profile(
                    Observation::Unsupported(crate::nat::ServerCapability::OtherAddress),
                    Observation::Unsupported(crate::nat::ServerCapability::ChangeRequest),
                    Confidence::Low,
                ),
                ProfileStatus::Unsupported,
                StrategyReason::ProfileUnsupported,
            ),
            (
                profile(
                    Observation::Failed(crate::nat::NatProbeFailure::Timeout),
                    Observation::Unknown(UnknownReason::NotRequested),
                    Confidence::Low,
                ),
                ProfileStatus::Failed,
                StrategyReason::ProfileFailed,
            ),
        ];
        for (profile, status, reason) in cases {
            let mut evidence = StrategyEvidence::new(true, true);
            evidence.profile = Some(&profile);
            evidence.profile_age = Some(Duration::from_secs(1));
            let decision = decide(&evidence, &config);
            assert_eq!(decision.profile_status, status);
            assert_eq!(decision.reason, reason);
            assert_eq!(decision.punch_interval, DEFAULT_PUNCH_INTERVAL);
            assert_eq!(decision.max_probes_per_candidate, DEFAULT_MAX_PROBES);
        }
    }

    #[test]
    fn stale_profile_is_ignored() {
        let config = AdaptiveStrategyConfig::default();
        let profile = profile(
            Observation::Known(NatMapping::EndpointIndependent),
            Observation::Known(NatFiltering::EndpointIndependent),
            Confidence::High,
        );
        let mut evidence = StrategyEvidence::new(true, true);
        evidence.profile = Some(&profile);
        evidence.profile_age = Some(config.max_profile_age + Duration::from_secs(1));
        let decision = decide(&evidence, &config);
        assert_eq!(decision.profile_status, ProfileStatus::Stale);
        assert_eq!(decision.reason, StrategyReason::ProfileStale);
        assert_eq!(decision.punch_interval, DEFAULT_PUNCH_INTERVAL);
    }

    #[test]
    fn low_success_metrics_slow_down_within_bounds() {
        let config = AdaptiveStrategyConfig::default();
        let mut evidence = StrategyEvidence::new(true, true);
        evidence.punch_attempts = 10;
        evidence.punch_successes = 1;
        let decision = decide(&evidence, &config);
        assert_eq!(decision.punch_interval, Duration::from_millis(150));
        assert_eq!(decision.max_probes_per_candidate, DEFAULT_MAX_PROBES - 5);
        assert_eq!(decision.reason, StrategyReason::MetricsLowSuccess);
    }

    #[test]
    fn high_success_metrics_speed_up_within_bounds() {
        let config = AdaptiveStrategyConfig::default();
        let mut evidence = StrategyEvidence::new(true, true);
        evidence.punch_attempts = 8;
        evidence.punch_successes = 7;
        let decision = decide(&evidence, &config);
        assert_eq!(decision.punch_interval, Duration::from_millis(75));
        assert_eq!(decision.reason, StrategyReason::MetricsHighSuccess);
    }

    #[test]
    fn observed_ipv6_failures_flip_family_order_but_keep_fallback() {
        let config = AdaptiveStrategyConfig::default();
        let mut evidence = StrategyEvidence::new(true, true);
        evidence.ipv6_attempts = 4;
        evidence.ipv6_successes = 0;
        evidence.ipv4_attempts = 2;
        evidence.ipv4_successes = 2;
        let decision = decide(&evidence, &config);
        assert_eq!(decision.family_preference, FamilyPreference::Ipv4First);
        assert_eq!(decision.reason, StrategyReason::MetricsIpv6Failure);
        let selection = plan_families(true, true, decision.family_preference);
        assert_eq!(
            selection.plan.as_slice(),
            &[AddressFamily::Ipv4, AddressFamily::Ipv6]
        );
        assert!(selection.plan.has_fallback());
    }

    #[test]
    fn family_plans_are_bounded_and_never_invent_a_family() {
        assert_eq!(
            plan_families(true, true, FamilyPreference::Ipv6First)
                .plan
                .as_slice(),
            &[AddressFamily::Ipv6, AddressFamily::Ipv4]
        );
        assert_eq!(
            plan_families(true, false, FamilyPreference::Ipv4First)
                .plan
                .as_slice(),
            &[AddressFamily::Ipv6]
        );
        assert_eq!(
            plan_families(false, true, FamilyPreference::Ipv6First)
                .plan
                .as_slice(),
            &[AddressFamily::Ipv4]
        );
        assert!(plan_families(false, false, FamilyPreference::Ipv6First)
            .plan
            .as_slice()
            .is_empty());
        assert_eq!(
            plan_families(true, true, FamilyPreference::Ipv4First).reason,
            FamilyReason::Ipv6ObservedFailure
        );
    }

    #[test]
    fn strategy_configuration_bounds_are_enforced() {
        assert!(AdaptiveStrategyConfig::default().validate().is_ok());
        let config = AdaptiveStrategyConfig {
            max_profile_age: MAX_PROFILE_AGE + Duration::from_secs(1),
            ..AdaptiveStrategyConfig::default()
        };
        assert!(config.validate().is_err());
        let config = AdaptiveStrategyConfig {
            max_punch_interval: MAX_PUNCH_INTERVAL + Duration::from_millis(1),
            ..AdaptiveStrategyConfig::default()
        };
        assert!(config.validate().is_err());
        let config = AdaptiveStrategyConfig {
            min_probes: 1,
            ..AdaptiveStrategyConfig::default()
        };
        assert!(config.validate().is_err());
        let config = AdaptiveStrategyConfig {
            base_max_probes: MAX_PROBES + 1,
            ..AdaptiveStrategyConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn strategy_never_claims_reachability_from_a_profile() {
        // A permissive profile only changes timing; family availability is
        // still required and the plan never contains a relay.
        let config = AdaptiveStrategyConfig::default();
        let profile = profile(
            Observation::Known(NatMapping::EndpointIndependent),
            Observation::Known(NatFiltering::EndpointIndependent),
            Confidence::High,
        );
        let mut evidence = StrategyEvidence::new(false, false);
        evidence.profile = Some(&profile);
        evidence.profile_age = Some(Duration::ZERO);
        let decision = decide(&evidence, &config);
        let selection = plan_families(false, false, decision.family_preference);
        assert!(selection.plan.as_slice().is_empty());
        assert_eq!(decision.family_preference, FamilyPreference::Ipv4Only);
    }
}
