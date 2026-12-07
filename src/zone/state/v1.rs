//! Version 1 of the zone state file.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use camino::Utf8Path;
use cascade_zonedata::SoaRecord;
use domain::base::Name;
use domain::base::{Rtype, Serial, Ttl};
use domain::dep::octseq::Array;
use domain::dnssec::sign::keys::keyset::UnixTime;
use domain::new::base::Record;
use domain::new::base::name::{NameBuf, RevNameBuf};
use domain::new::base::rdata::Soa;
use domain::new::base::utils::dst::UnsizedCopy;
use domain::new::base::wire::{BuildBytes, ParseBytes};
use domain::tsig::KeyName;
use serde::{Deserialize, Serialize};

use crate::loader::Source;
use crate::persistence::zone::{
    PersistedDiffFileInfo, PersistedDiffManager, PersistedDiffRecordSource, PersistenceState,
};
use crate::policy::{NameserverCommsPolicy, OutboundPolicy};
use crate::tsig::TsigStore;
use crate::zone::instance::*;
use crate::zone::{HistoryItem, Instances, LoadedInstance, SignedInstance};
use crate::{
    policy::{
        AutoConfig, DsAlgorithm, KeyManagerPolicy, KeyParameters, KeyValidity, LoaderPolicy,
        PolicyVersion, ReviewPolicy, ServerPolicy, SignerDenialPolicy, SignerPolicy,
        SignerSerialPolicy,
    },
    zone::ZoneState,
};

use super::MissingTsigKeyError;

//----------- Spec -------------------------------------------------------------

/// A zone state file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Spec {
    /// The current policy.
    ///
    /// The full details of the policy are stored here, as there may be a newer
    /// version of the policy that is not yet in use.
    pub policy: Option<PolicySpec>,

    /// Whether the zone is in maintenance mode
    ///
    /// Maintenance mode means that Cascade won't start loading and signing
    /// operations automatically.
    pub maintenance_mode: bool,

    /// Instances of the zone.
    pub instances: InstancesSpec,

    /// The source of the zone.
    pub source: ZoneLoadSourceSpec,

    /// We expect this from the key manager. These are the types that
    /// the key manager takes control over in the apex. Use this to
    /// determine if the zone needs resigning. If what is stored here is
    /// different from what we get from the key manager, then update this
    /// field and resign the zone. Maybe this should be associated with
    /// a signed instance of a zone to avoid problems when a signed zone
    /// gets rejected.
    pub apex_remove: HashSet<Rtype>,

    /// Same comment as for apex_remove. But this is about the records
    /// that should be added to the apex after removing the apex_remove
    /// types.
    pub apex_extra: Vec<String>,

    /// This field is set based on the key tags of the keys that need to
    /// sign the zone. It doesn't say anything about how the zone is
    /// currently signed, just what the goal is. This field is used to
    /// detiermine when a ZSK or CSK key roll has started and the zone
    /// needs to be resigned with a new key.
    pub key_tags: HashSet<u16>,

    /// Record when key_tags has changed. We take this as the start of a key
    /// roll. This start time is used to compute which percentage of
    /// RRsets that should have signatures from the new key.
    pub key_roll: Option<UnixTime>,

    /// Record when the last time signtures were refreshed. This is used
    /// together with the signature_refresh_interval value in policy to
    /// determine when to refresh signatures next. Maybe this should be
    /// associated with a signed instance of a zone to avoid problems when
    /// a signed zone gets rejected.
    pub last_signature_refresh: UnixTime,

    /// Record the SOA serial of the last signed version of the zone.
    /// We use a serial only once, even if the signed zone gets rejected.
    pub previous_serial: Option<Serial>,

    /// History of interesting events that occurred for this zone.
    pub history: Vec<HistoryItem>,

    /// How the zone is persisted to disk.
    pub persistence: PersistenceSpec,
}

//--- Conversion

impl Spec {
    /// Build into this specification.
    pub fn build(zone: &ZoneState) -> Self {
        Self {
            policy: zone.policy.as_ref().map(|p| PolicySpec::build(p)),
            maintenance_mode: zone.maintenance_mode,
            instances: InstancesSpec::build(&zone.instances),
            source: ZoneLoadSourceSpec::build(&zone.loader.source),
            apex_remove: zone.apex_remove.clone(),
            apex_extra: zone.apex_extra.clone(),
            key_tags: zone.key_tags.clone(),
            key_roll: zone.key_roll.clone(),
            last_signature_refresh: zone.last_signature_refresh.clone(),
            previous_serial: zone.previous_serial,
            history: {
                let offset = zone.history.len().min(1024);
                zone.history[offset..].to_vec()
            },
            persistence: PersistenceSpec::build(&zone.persistence),
        }
    }
}

//----------- PolicySpec -------------------------------------------------------

/// The policy details for a zone.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PolicySpec {
    /// The name of the policy.
    pub name: Box<str>,

    /// How zones are loaded.
    pub loader: LoaderPolicySpec,

    /// Zone key management.
    pub key_manager: KeyManagerPolicySpec,

    /// How zones are signed.
    pub signer: SignerPolicySpec,

    /// How zones are served.
    pub server: ServerPolicySpec,
}

//--- Conversion

impl PolicySpec {
    /// Parse from this specification.
    pub fn parse(self) -> PolicyVersion {
        PolicyVersion {
            name: self.name,
            loader: self.loader.parse(),
            key_manager: self.key_manager.parse(),
            signer: self.signer.parse(),
            server: self.server.parse(),
        }
    }

    /// Build into this specification.
    pub fn build(policy: &PolicyVersion) -> Self {
        Self {
            name: policy.name.clone(),
            loader: LoaderPolicySpec::build(&policy.loader),
            key_manager: KeyManagerPolicySpec::build(&policy.key_manager),
            signer: SignerPolicySpec::build(&policy.signer),
            server: ServerPolicySpec::build(&policy.server),
        }
    }
}

//----------- LoaderPolicySpec -------------------------------------------------

/// Policy for loading zones.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LoaderPolicySpec {
    /// Reviewing loaded zones.
    pub review: ReviewPolicySpec,
}

//--- Conversion

impl LoaderPolicySpec {
    /// Parse from this specification.
    pub fn parse(self) -> LoaderPolicy {
        LoaderPolicy {
            review: self.review.parse(),
        }
    }

    /// Build into this specification.
    pub fn build(policy: &LoaderPolicy) -> Self {
        Self {
            review: ReviewPolicySpec::build(&policy.review),
        }
    }
}

//----------- KeyManagerSpec ---------------------------------------------------

/// Policy for zone key management.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct KeyManagerPolicySpec {
    /// Whether and which HSM server is being used.
    pub hsm_server_id: Option<String>,

    /// Whether to use a CSK (if true) or a KSK and a ZSK.
    use_csk: bool,

    /// Algorithm and other parameters for key generation.
    algorithm: KeyParameters,

    /// Validity of KSKs.
    ksk_validity: KeyValiditySpec,
    /// Validity of ZSKs.
    zsk_validity: KeyValiditySpec,
    /// Validity of CSKs.
    csk_validity: KeyValiditySpec,

    /// Configuration variable for automatic KSK rolls.
    auto_ksk: AutoConfig,
    /// Configuration variable for automatic ZSK rolls.
    auto_zsk: AutoConfig,
    /// Configuration variable for automatic CSK rolls.
    auto_csk: AutoConfig,
    /// Configuration variable for automatic algorithm rolls.
    auto_algorithm: AutoConfig,

    /// DNSKEY signature inception offset (positive values are subtracted
    ///from the current time).
    dnskey_inception_offset: u32,

    /// DNSKEY signature lifetime
    dnskey_signature_lifetime: u32,

    /// The required remaining signature lifetime.
    dnskey_remain_time: u32,

    /// CDS/CDNSKEY signature inception offset
    cds_inception_offset: u32,

    /// CDS/CDNSKEY signature lifetime
    cds_signature_lifetime: u32,

    /// The required remaining signature lifetime.
    cds_remain_time: u32,

    /// The DS hash algorithm.
    ds_algorithm: DsAlgorithmSpec,

    /// The TTL to use when creating DNSKEY/CDS/CDNSKEY records.
    default_ttl: Ttl,

    /// Automatically remove keys that are no longer in use.
    auto_remove: bool,

    /// Remove old keys after this amount of time.
    auto_remove_delay: u64,

    /// Nameservers to check for RRSIG propagation during a key roll.
    publication_nameservers: Vec<NameserverCommsSpec>,
}

//--- Conversion

impl KeyManagerPolicySpec {
    /// Parse from this specification.
    pub fn parse(self) -> KeyManagerPolicy {
        KeyManagerPolicy {
            hsm_server_id: self.hsm_server_id,
            use_csk: self.use_csk,
            algorithm: self.algorithm,
            ksk_validity: self.ksk_validity.into(),
            zsk_validity: self.zsk_validity.into(),
            csk_validity: self.csk_validity.into(),
            auto_ksk: self.auto_ksk,
            auto_zsk: self.auto_zsk,
            auto_csk: self.auto_csk,
            auto_algorithm: self.auto_algorithm,
            dnskey_inception_offset: self.dnskey_inception_offset,
            dnskey_signature_lifetime: self.dnskey_signature_lifetime,
            dnskey_remain_time: self.dnskey_remain_time,
            cds_inception_offset: self.cds_inception_offset,
            cds_signature_lifetime: self.cds_signature_lifetime,
            cds_remain_time: self.cds_remain_time,
            ds_algorithm: self.ds_algorithm.into(),
            default_ttl: self.default_ttl,
            auto_remove: self.auto_remove,
            auto_remove_delay: Duration::from_secs(self.auto_remove_delay),
            publication_nameservers: self
                .publication_nameservers
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }

    /// Build into this specification.
    pub fn build(policy: &KeyManagerPolicy) -> Self {
        Self {
            hsm_server_id: policy.hsm_server_id.clone(),
            use_csk: policy.use_csk,
            algorithm: policy.algorithm.clone(),
            ksk_validity: policy.ksk_validity.clone().into(),
            zsk_validity: policy.zsk_validity.clone().into(),
            csk_validity: policy.csk_validity.clone().into(),
            auto_ksk: policy.auto_ksk.clone(),
            auto_zsk: policy.auto_zsk.clone(),
            auto_csk: policy.auto_csk.clone(),
            auto_algorithm: policy.auto_algorithm.clone(),
            dnskey_inception_offset: policy.dnskey_inception_offset,
            dnskey_signature_lifetime: policy.dnskey_signature_lifetime,
            dnskey_remain_time: policy.dnskey_remain_time,
            cds_inception_offset: policy.cds_inception_offset,
            cds_signature_lifetime: policy.cds_signature_lifetime,
            cds_remain_time: policy.cds_remain_time,
            ds_algorithm: policy.ds_algorithm.clone().into(),
            default_ttl: policy.default_ttl,
            auto_remove: policy.auto_remove,
            auto_remove_delay: policy.auto_remove_delay.as_secs(),
            publication_nameservers: policy
                .publication_nameservers
                .iter()
                .cloned()
                .map(Into::into)
                .collect(),
        }
    }
}

//----------- KeyValiditySpec --------------------------------------------------

/// The validity of a key.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum KeyValiditySpec {
    /// The key is valid for a finite duration.
    Finite(u32),

    /// The key is valid forever.
    Forever,
}

impl From<KeyValiditySpec> for KeyValidity {
    fn from(value: KeyValiditySpec) -> Self {
        match value {
            KeyValiditySpec::Finite(span) => Self::Finite(span),
            KeyValiditySpec::Forever => Self::Forever,
        }
    }
}

impl From<KeyValidity> for KeyValiditySpec {
    fn from(value: KeyValidity) -> Self {
        match value {
            KeyValidity::Finite(span) => Self::Finite(span),
            KeyValidity::Forever => Self::Forever,
        }
    }
}

//----------- DsAlgorithmSpec --------------------------------------------------

/// The hash algorithm to use for DS records.
///
/// Note the RFC 8624 has (for DNSSEC delegation use) a MUST for SHA-256,
/// a MAY for SHA-384 and a MUST NOT for SHA-1 and GOST R 34.11-94.
/// Therefore, we only support SHA-256 and SHA-384 and the default is
/// SHA-256.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DsAlgorithmSpec {
    /// Hash the public key using SHA-256.
    Sha256,

    /// Hash the public key using SHA-384.
    Sha384,
}

impl From<DsAlgorithmSpec> for DsAlgorithm {
    fn from(value: DsAlgorithmSpec) -> Self {
        match value {
            DsAlgorithmSpec::Sha256 => Self::Sha256,
            DsAlgorithmSpec::Sha384 => Self::Sha384,
        }
    }
}

impl From<DsAlgorithm> for DsAlgorithmSpec {
    fn from(value: DsAlgorithm) -> Self {
        match value {
            DsAlgorithm::Sha256 => Self::Sha256,
            DsAlgorithm::Sha384 => Self::Sha384,
        }
    }
}

//----------- SignerPolicySpec -------------------------------------------------

/// Policy for signing zones.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SignerPolicySpec {
    /// The serial number generation policy.
    pub serial_policy: SignerSerialPolicySpec,

    /// The offset for record signature inceptions, in seconds.
    pub sig_inception_offset: u32,

    /// How long record signatures will be valid for, in seconds.
    pub sig_validity_time: u32,

    /// How long before expiration a new signature has to be generated, in seconds.
    pub sig_remain_time: u32,

    /// How often to refresh some amount of signatures to make resigning
    /// smoother.
    pub signature_refresh_interval: u32,

    /// How long should it take to resign a zone during a ZSK or CSK roll.
    pub key_roll_time: u32,

    /// How denial-of-existence records are generated.
    pub denial: SignerDenialPolicySpec,

    /// Reviewing signed zones.
    pub review: ReviewPolicySpec,
}

//--- Conversion

impl SignerPolicySpec {
    /// Parse from this specification.
    pub fn parse(self) -> SignerPolicy {
        SignerPolicy {
            serial_policy: self.serial_policy.parse(),
            sig_inception_offset: self.sig_inception_offset,
            sig_validity_time: self.sig_validity_time,
            sig_remain_time: self.sig_remain_time,
            signature_refresh_interval: self.signature_refresh_interval,
            key_roll_time: self.key_roll_time,
            denial: self.denial.parse(),
            review: self.review.parse(),
        }
    }

    /// Build into this specification.
    pub fn build(policy: &SignerPolicy) -> Self {
        Self {
            serial_policy: SignerSerialPolicySpec::build(policy.serial_policy),
            sig_inception_offset: policy.sig_inception_offset,
            sig_validity_time: policy.sig_validity_time,
            sig_remain_time: policy.sig_remain_time,
            signature_refresh_interval: policy.signature_refresh_interval,
            key_roll_time: policy.key_roll_time,
            denial: SignerDenialPolicySpec::build(&policy.denial),
            review: ReviewPolicySpec::build(&policy.review),
        }
    }
}

//----------- SignerSerialPolicySpec -------------------------------------------

/// Policy for generating serial numbers.
#[derive(Copy, Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum SignerSerialPolicySpec {
    /// Use the same serial number as the unsigned zone.
    Keep,

    /// Increment the serial number on every change.
    Counter,

    /// Use the current Unix time, in seconds.
    ///
    /// New versions of the zone cannot be generated in the same second.
    UnixTime,

    /// Set the serial number to `<YYYY><MM><DD><xx>`.
    DateCounter,
}

//--- Conversion

impl SignerSerialPolicySpec {
    /// Parse from this specification.
    pub fn parse(self) -> SignerSerialPolicy {
        match self {
            Self::Keep => SignerSerialPolicy::Keep,
            Self::Counter => SignerSerialPolicy::Counter,
            Self::UnixTime => SignerSerialPolicy::UnixTime,
            Self::DateCounter => SignerSerialPolicy::DateCounter,
        }
    }

    /// Build into this specification.
    pub fn build(policy: SignerSerialPolicy) -> Self {
        match policy {
            SignerSerialPolicy::Keep => Self::Keep,
            SignerSerialPolicy::Counter => Self::Counter,
            SignerSerialPolicy::UnixTime => Self::UnixTime,
            SignerSerialPolicy::DateCounter => Self::DateCounter,
        }
    }
}

//----------- SignerDenialPolicySpec -------------------------------------------

/// Spec for generating denial-of-existence records.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, tag = "type")]
pub enum SignerDenialPolicySpec {
    /// Generate NSEC records.
    NSec,

    /// Generate NSEC3 records.
    NSec3 {
        /// Whether and how to enable NSEC3 Opt-Out.
        opt_out: bool,
    },
}

//--- Conversion

impl SignerDenialPolicySpec {
    /// Parse from this specification.
    pub fn parse(self) -> SignerDenialPolicy {
        match self {
            SignerDenialPolicySpec::NSec => SignerDenialPolicy::NSec,
            SignerDenialPolicySpec::NSec3 { opt_out } => SignerDenialPolicy::NSec3 { opt_out },
        }
    }

    /// Build into this specification.
    pub fn build(policy: &SignerDenialPolicy) -> Self {
        match *policy {
            SignerDenialPolicy::NSec => SignerDenialPolicySpec::NSec,
            SignerDenialPolicy::NSec3 { opt_out } => SignerDenialPolicySpec::NSec3 { opt_out },
        }
    }
}

//--- Default

impl Default for SignerDenialPolicySpec {
    fn default() -> Self {
        Self::NSec3 { opt_out: false }
    }
}

//----------- ReviewPolicySpec -------------------------------------------------

/// Policy for reviewing loaded/signed zones.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ReviewPolicySpec {
    /// Whether review is required.
    pub mode: ReviewPolicyMode,

    /// A command hook for reviewing a new version of the zone.
    pub on_reject: ReviewPolicyOnReject,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum ReviewPolicyMode {
    Off,
    Manual,
    Script { hook: String },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum ReviewPolicyOnReject {
    Discard,
    Halt,
}

//--- Conversion

impl ReviewPolicySpec {
    /// Parse from this specification.
    pub fn parse(self) -> ReviewPolicy {
        ReviewPolicy {
            mode: match self.mode {
                ReviewPolicyMode::Off => crate::policy::ReviewMode::Off,
                ReviewPolicyMode::Manual => crate::policy::ReviewMode::Manual,
                ReviewPolicyMode::Script { hook } => crate::policy::ReviewMode::Script { hook },
            },
            on_reject: match self.on_reject {
                ReviewPolicyOnReject::Discard => crate::policy::RejectionPolicy::Discard,
                ReviewPolicyOnReject::Halt => crate::policy::RejectionPolicy::Halt,
            },
        }
    }

    /// Build into this specification.
    pub fn build(policy: &ReviewPolicy) -> Self {
        Self {
            mode: match policy.mode.clone() {
                crate::policy::ReviewMode::Off => ReviewPolicyMode::Off,
                crate::policy::ReviewMode::Manual => ReviewPolicyMode::Manual,
                crate::policy::ReviewMode::Script { hook } => ReviewPolicyMode::Script { hook },
            },
            on_reject: match policy.on_reject {
                crate::policy::RejectionPolicy::Discard => ReviewPolicyOnReject::Discard,
                crate::policy::RejectionPolicy::Halt => ReviewPolicyOnReject::Halt,
            },
        }
    }
}

//----------- ServerPolicySpec -------------------------------------------------

/// Policy for serving zones.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ServerPolicySpec {
    pub outbound: OutboundSpec,
}

//--- Conversion

impl ServerPolicySpec {
    /// Parse from this specification.
    pub fn parse(self) -> ServerPolicy {
        ServerPolicy {
            outbound: self.outbound.into(),
        }
    }

    /// Build into this specification.
    pub fn build(policy: &ServerPolicy) -> Self {
        Self {
            outbound: policy.outbound.clone().into(),
        }
    }
}

//----------- OutboundSpec ---------------------------------------------------

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct OutboundSpec {
    /// The set of nameservers to which zone transfers may be provided.
    pub provide_xfr_to: Vec<NameserverCommsSpec>,

    /// The set of nameservers to which NOTIFY messages should be sent.
    pub send_notify_to: Vec<NameserverCommsSpec>,

    /// The maximum number of IXFR diffs to keep.
    pub max_diffs: usize,

    /// The maximum percentage of change allowed for a single IXFR diff.
    pub max_diffs_size: usize,
}

impl From<OutboundSpec> for OutboundPolicy {
    fn from(
        OutboundSpec {
            provide_xfr_to,
            send_notify_to,
            max_diffs,
            max_diffs_size,
        }: OutboundSpec,
    ) -> Self {
        Self {
            provide_xfr_to: provide_xfr_to.into_iter().map(Into::into).collect(),
            send_notify_to: send_notify_to.into_iter().map(Into::into).collect(),
            max_diffs,
            max_diffs_size,
        }
    }
}

impl From<OutboundPolicy> for OutboundSpec {
    fn from(
        OutboundPolicy {
            provide_xfr_to,
            send_notify_to,
            max_diffs,
            max_diffs_size,
        }: OutboundPolicy,
    ) -> Self {
        Self {
            provide_xfr_to: provide_xfr_to.into_iter().map(Into::into).collect(),
            send_notify_to: send_notify_to.into_iter().map(Into::into).collect(),
            max_diffs,
            max_diffs_size,
        }
    }
}

//----------- NameserverCommsSpec --------------------------------------------

/// Policy for communicating with another namesever.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct NameserverCommsSpec {
    /// The address to send NOTIFYs to or allow XFRs from.
    pub addr: SocketAddr,

    /// An optional TSIG key to sign and authenticate messages with.
    pub tsig_key_name: Option<KeyName>,
}

impl From<NameserverCommsSpec> for NameserverCommsPolicy {
    fn from(
        NameserverCommsSpec {
            addr,
            tsig_key_name,
        }: NameserverCommsSpec,
    ) -> Self {
        Self {
            addr,
            tsig_key_name,
        }
    }
}

impl From<NameserverCommsPolicy> for NameserverCommsSpec {
    fn from(
        NameserverCommsPolicy {
            addr,
            tsig_key_name,
        }: NameserverCommsPolicy,
    ) -> Self {
        Self {
            addr,
            tsig_key_name,
        }
    }
}

//----------- InstancesSpec ----------------------------------------------------

/// Known instances of a zone.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct InstancesSpec {
    /// The upcoming instance (at the time of persistence), if any.
    pub upcoming: Option<UpcomingInstanceSpec>,

    /// The current instance of the zone (at the time of persistence).
    pub current: Option<CurrentInstanceSpec>,

    /// Obsolete instances.
    pub obsolete: ObsoleteInstancesSpec,

    /// The next usable loaded instance ID.
    pub next_loaded_id: u64,
    //
    // TODO:
    // - Abandoned instances.
}

// TODO: It's frustrating that the `current`->`persisted` switch happens here,
// rather than at some higher level. It feels like a good place for it could
// be a version-independent persistence format, but that would introduce even
// more boilerplate.

impl InstancesSpec {
    /// Parse from this specification.
    pub fn parse(self) -> Instances {
        let Self {
            upcoming,
            current,
            obsolete,
            next_loaded_id,
        } = self;

        Instances {
            upcoming: None,
            current: None,
            obsolete: obsolete.parse(),
            persisted: current.map(|p| p.parse()),
            lost_upcoming: upcoming.map(|p| p.parse()),
            next_loaded_id,
        }
    }

    /// Build into this specification.
    pub fn build(instances: &Instances) -> Self {
        let Instances {
            ref upcoming,
            ref current,
            ref obsolete,
            ref persisted,
            lost_upcoming: _,
            next_loaded_id,
        } = *instances;

        Self {
            upcoming: upcoming.as_ref().map(UpcomingInstanceSpec::build),
            current: current
                .as_ref()
                .map(CurrentInstanceSpec::build_current)
                .or(persisted.as_ref().map(CurrentInstanceSpec::build_persisted)),
            obsolete: ObsoleteInstancesSpec::build(obsolete),
            next_loaded_id,
        }
    }
}

//----------- UpcomingInstanceSpec ---------------------------------------------

/// An upcoming instance of a zone.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct UpcomingInstanceSpec {
    /// The loaded instance.
    pub loaded: Option<LoadedInstanceSpec>,

    /// The signed instance.
    pub signed: Option<SignedInstanceSpec>,
}

impl UpcomingInstanceSpec {
    /// Parse from this specification.
    pub fn parse(self) -> LostUpcomingInstance {
        let Self { loaded, signed } = self;

        LostUpcomingInstance {
            loaded: loaded.map(|i| i.parse()),
            signed: signed.map(|i| i.parse()),
        }
    }

    /// Build into this specification.
    pub fn build(instance: &UpcomingInstance) -> Self {
        let UpcomingInstance {
            ref loaded,
            ref signed,
        } = *instance;

        Self {
            loaded: loaded.as_deref().map(LoadedInstanceSpec::build),
            signed: signed.as_deref().map(SignedInstanceSpec::build),
        }
    }
}

//----------- CurrentInstanceSpec ----------------------------------------------

/// The current instance of a zone (at the time of persistence).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct CurrentInstanceSpec {
    /// The loaded instance.
    pub loaded: LoadedInstanceSpec,

    /// The signed instance.
    pub signed: SignedInstanceSpec,

    /// When the instance was published.
    pub pub_time: SystemTime,
}

impl CurrentInstanceSpec {
    /// Parse from this specification.
    pub fn parse(self) -> PersistedInstance {
        let Self {
            loaded,
            signed,
            pub_time,
        } = self;

        PersistedInstance {
            loaded: loaded.parse(),
            signed: signed.parse(),
            pub_time,
        }
    }

    /// Build from a [`CurrentInstance`].
    pub fn build_current(instance: &CurrentInstance) -> Self {
        let CurrentInstance {
            ref loaded,
            ref signed,
            pub_time,
        } = *instance;

        Self {
            loaded: LoadedInstanceSpec::build(loaded),
            signed: SignedInstanceSpec::build(signed),
            pub_time,
        }
    }

    /// Build from a [`PersistedInstance`].
    pub fn build_persisted(instance: &PersistedInstance) -> Self {
        let PersistedInstance {
            ref loaded,
            ref signed,
            pub_time,
        } = *instance;

        Self {
            loaded: LoadedInstanceSpec::build(loaded),
            signed: SignedInstanceSpec::build(signed),
            pub_time,
        }
    }
}

//----------- ObsoleteInstancesSpec --------------------------------------------

/// Obsolete instances of a zone.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ObsoleteInstancesSpec {
    /// The instances, from oldest to newest, grouped by loaded instance.
    pub per_load: Vec<ObsoleteInstancesPerLoadSpec>,

    /// Signed instances paired with the current/persisted loaded instance.
    pub latest_signed: Vec<ObsoleteSignedInstanceSpec>,
}

impl ObsoleteInstancesSpec {
    /// Parse from this specification.
    pub fn parse(self) -> ObsoleteInstances {
        let Self {
            per_load,
            latest_signed,
        } = self;

        ObsoleteInstances {
            per_load: per_load.into_iter().map(|i| i.parse()).collect(),
            latest_signed: latest_signed.into_iter().map(|i| i.parse()).collect(),
        }
    }

    /// Build into this specification.
    pub fn build(instances: &ObsoleteInstances) -> Self {
        let ObsoleteInstances {
            ref per_load,
            ref latest_signed,
        } = *instances;

        Self {
            per_load: per_load
                .iter()
                .map(ObsoleteInstancesPerLoadSpec::build)
                .collect(),
            latest_signed: latest_signed
                .iter()
                .map(ObsoleteSignedInstanceSpec::build)
                .collect(),
        }
    }
}

/// Obsolete instances per loaded instance.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ObsoleteInstancesPerLoadSpec {
    /// The loaded instance.
    pub loaded: ObsoleteLoadedInstanceSpec,

    /// The signed instances, from oldest to newest.
    pub signed: Vec<ObsoleteSignedInstanceSpec>,
}

impl ObsoleteInstancesPerLoadSpec {
    /// Parse from this specification.
    pub fn parse(self) -> ObsoleteInstancesPerLoad {
        let Self { loaded, signed } = self;

        ObsoleteInstancesPerLoad {
            loaded: loaded.parse(),
            signed: signed.into_iter().map(|i| i.parse()).collect(),
        }
    }

    /// Build into this specification.
    pub fn build(instances: &ObsoleteInstancesPerLoad) -> Self {
        let ObsoleteInstancesPerLoad {
            ref loaded,
            ref signed,
        } = *instances;

        Self {
            loaded: ObsoleteLoadedInstanceSpec::build(loaded),
            signed: signed
                .iter()
                .map(ObsoleteSignedInstanceSpec::build)
                .collect(),
        }
    }
}

//----------- ObsoleteLoadedInstanceSpec ---------------------------------------

/// An obsolete loaded instance.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ObsoleteLoadedInstanceSpec {
    /// The inner loaded instance.
    pub inner: LoadedInstanceSpec,

    /// The size of the diff from this instance to the succeeding one.
    pub diff_size_into_next: Option<NonZeroU64>,
}

impl ObsoleteLoadedInstanceSpec {
    /// Parse from this specification.
    pub fn parse(self) -> ObsoleteLoadedInstance {
        let Self {
            inner,
            diff_size_into_next,
        } = self;

        ObsoleteLoadedInstance {
            inner: inner.parse(),
            diff_size_into_next,
            diff_into_next: None,
        }
    }

    /// Build into this specification.
    pub fn build(instance: &ObsoleteLoadedInstance) -> Self {
        let ObsoleteLoadedInstance {
            ref inner,
            diff_size_into_next,
            diff_into_next: _,
        } = *instance;

        Self {
            inner: LoadedInstanceSpec::build(inner),
            diff_size_into_next,
        }
    }
}

//----------- ObsoleteSignedInstanceSpec ---------------------------------------

/// An obsolete signed instance.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ObsoleteSignedInstanceSpec {
    /// The inner signed instance.
    pub inner: SignedInstanceSpec,

    /// The size of the diff from this instance to the succeeding one.
    pub diff_size_into_next: Option<NonZeroU64>,
}

impl ObsoleteSignedInstanceSpec {
    /// Parse from this specification.
    pub fn parse(self) -> ObsoleteSignedInstance {
        let Self {
            inner,
            diff_size_into_next,
        } = self;

        ObsoleteSignedInstance {
            inner: inner.parse(),
            diff_size_into_next,
            diff_into_next: None,
        }
    }

    /// Build into this specification.
    pub fn build(instance: &ObsoleteSignedInstance) -> Self {
        let ObsoleteSignedInstance {
            ref inner,
            diff_size_into_next,
            diff_into_next: _,
        } = *instance;

        Self {
            inner: SignedInstanceSpec::build(inner),
            diff_size_into_next,
        }
    }
}

//----------- LoadedInstanceSpec -----------------------------------------------

/// A loaded instance of a zone.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LoadedInstanceSpec {
    /// The ID of the loaded instance.
    pub id: LoadedInstanceIdSpec,

    /// The next usable signed instance ID relative to this.
    pub next_signed_id: u64,

    /// The SOA record of this instance.
    ///
    /// The record is serialized to the DNS wire format.
    pub soa: Box<[u8]>,

    /// The number of loaded records.
    pub num_records: NonZeroU64,
}

impl LoadedInstanceSpec {
    /// Parse from this specification.
    pub fn parse(self) -> LoadedInstance {
        let Self {
            id,
            next_signed_id,
            soa,
            num_records,
        } = self;

        let id = id.parse();

        // TODO: Don't panic on failure; move this into Serde.
        let soa = SoaRecord(Record::parse_bytes(&soa).unwrap().transform(
            |name: RevNameBuf| name.unsized_copy_into(),
            |data: Soa<NameBuf>| data.map_names(|n| n.unsized_copy_into()),
        ));

        LoadedInstance {
            id,
            next_signed_id,
            soa,
            num_records,
        }
    }

    /// Build into this specification.
    pub fn build(instance: &LoadedInstance) -> Self {
        let LoadedInstance {
            id,
            next_signed_id,
            ref soa,
            num_records,
        } = *instance;

        let id = LoadedInstanceIdSpec::build(id);

        let mut buffer = vec![0u8; soa.0.built_bytes_size()];
        assert!(soa.0.build_bytes(&mut buffer).unwrap().is_empty());
        let soa = buffer.into_boxed_slice();

        Self {
            id,
            next_signed_id,
            soa,
            num_records,
        }
    }
}

/// The ID of a loaded instance.
#[derive(Copy, Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LoadedInstanceIdSpec(pub u64);

impl LoadedInstanceIdSpec {
    /// Parse from this specification.
    pub fn parse(self) -> LoadedInstanceId {
        LoadedInstanceId(self.0)
    }

    /// Build into this specification.
    pub fn build(id: LoadedInstanceId) -> Self {
        Self(id.0)
    }
}

//----------- SignedInstanceSpec -----------------------------------------------

/// A signed instance of a zone.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SignedInstanceSpec {
    /// The ID of the instance.
    pub id: SignedInstanceIdSpec,

    /// The SOA record of this instance.
    ///
    /// The record is serialized to the DNS wire format.
    pub soa: Box<[u8]>,

    /// The number of generated records.
    pub num_generated_records: NonZeroU64,

    /// The number of records included from the loaded instance.
    pub num_loaded_records: u64,

    /// The minimum signature expiration time.
    pub min_expiration: Option<SystemTime>,
}

impl SignedInstanceSpec {
    /// Parse from this specification.
    pub fn parse(self) -> SignedInstance {
        let Self {
            id,
            soa,
            num_generated_records,
            num_loaded_records,
            min_expiration,
        } = self;

        let id = id.parse();

        // TODO: Don't panic on failure; move this into Serde.
        let soa = SoaRecord(Record::parse_bytes(&soa).unwrap().transform(
            |name: RevNameBuf| name.unsized_copy_into(),
            |data: Soa<NameBuf>| data.map_names(|n| n.unsized_copy_into()),
        ));

        SignedInstance {
            id,
            soa,
            num_generated_records,
            num_loaded_records,
            min_expiration,
        }
    }

    /// Build into this specification.
    pub fn build(instance: &SignedInstance) -> Self {
        let SignedInstance {
            id,
            ref soa,
            num_generated_records,
            num_loaded_records,
            min_expiration,
        } = *instance;

        let id = SignedInstanceIdSpec::build(id);

        let mut buffer = vec![0u8; soa.0.built_bytes_size()];
        assert!(soa.0.build_bytes(&mut buffer).unwrap().is_empty());
        let soa = buffer.into_boxed_slice();

        Self {
            id,
            soa,
            num_generated_records,
            num_loaded_records,
            min_expiration,
        }
    }
}

/// The ID of a signed instance.
#[derive(Copy, Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SignedInstanceIdSpec(pub LoadedInstanceIdSpec, pub u64);

impl SignedInstanceIdSpec {
    /// Parse from this specification.
    pub fn parse(self) -> SignedInstanceId {
        SignedInstanceId(self.0.parse(), self.1)
    }

    /// Build into this specification.
    pub fn build(id: SignedInstanceId) -> Self {
        Self(LoadedInstanceIdSpec::build(id.0), id.1)
    }
}

//----------- ZoneLoadSourceSpec -----------------------------------------------

/// Where to load a zone from.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum ZoneLoadSourceSpec {
    /// Don't load the zone at all.
    None,

    /// Load from a zonefile on a disk.
    Zonefile {
        /// The path to the zonefile.
        path: Box<Utf8Path>,
    },

    /// Load from a DNS server via XFR.
    Server {
        /// The TCP/UDP address of the server.
        addr: SocketAddr,

        /// The TSIG key to use, if any.
        tsig_key: Option<Box<Name<Array<255>>>>,
    },
}

//--- Conversion

impl ZoneLoadSourceSpec {
    /// Parse from this specification.
    pub fn parse(self, tsig_store: &TsigStore) -> Result<Source, MissingTsigKeyError> {
        match self {
            Self::None => Ok(Source::None),
            Self::Zonefile { path } => Ok(Source::Zonefile { path }),
            Self::Server { addr, tsig_key } => {
                // Look up the TSIG key from the key store.
                let tsig_key = tsig_key
                    .map(|name| {
                        tsig_store
                            .get(&name)
                            .map(|key| key.inner.clone())
                            .ok_or(MissingTsigKeyError { name })
                    })
                    .transpose()?;

                Ok(Source::Server { addr, tsig_key })
            }
        }
    }

    /// Build into this specification.
    pub fn build(source: &Source) -> Self {
        match source.clone() {
            Source::None => Self::None,
            Source::Zonefile { path } => Self::Zonefile { path },
            Source::Server { addr, tsig_key } => Self::Server {
                addr,
                tsig_key: tsig_key.map(|key| key.name().clone().into()),
            },
        }
    }
}

//------------ PersistenceSpec -------------------------------------------------

/// How zone contents have been persisted to disk.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PersistenceSpec {
    /// The ID of an instance whose snapshot has been persisted to disk.
    pub snapshot_id: Option<SignedInstanceIdSpec>,

    /// Locations of persisted unsigned zone diffs to enable IXFR from
    /// the upstream to resume on restart, and to enable a complete latest
    /// unsigned version of the zone to be reconstituted.
    pub loaded_diffs: PersistedDiffsSpec,

    /// Locations of persisted signed zone diffs to ensure IXFR out toward
    /// downstreams is still possible after restart, and to enable a complete
    /// latest signed version of the zone to be reconsituted.
    pub signed_diffs: PersistedDiffsSpec,
}

impl PersistenceSpec {
    /// Parse from this specification.
    pub fn parse(self) -> PersistenceState {
        let Self {
            snapshot_id,
            loaded_diffs,
            signed_diffs,
        } = self;

        PersistenceState {
            ongoing: Default::default(),
            snapshot_id: snapshot_id.map(|id| id.parse()),
            loaded_diffs: loaded_diffs.parse(),
            signed_diffs: signed_diffs.parse(),
        }
    }

    /// Build into this specification.
    pub fn build(state: &PersistenceState) -> Self {
        let PersistenceState {
            ongoing: _,
            snapshot_id: persisted_snapshot_id,
            ref loaded_diffs,
            ref signed_diffs,
        } = *state;

        Self {
            snapshot_id: persisted_snapshot_id.map(SignedInstanceIdSpec::build),
            loaded_diffs: PersistedDiffsSpec::build_loaded(loaded_diffs),
            signed_diffs: PersistedDiffsSpec::build_signed(signed_diffs),
        }
    }
}

//------------ PersistedDiffsSpec --------------------------------------------

/// Information about a collection of persisted diffs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PersistedDiffsSpec {
    pub is_signed: bool,
    pub next_idx: usize,
    pub restore_base_idx: usize,
    pub diff_infos: Vec<PersistedDiffFileInfoSpec>,
}

impl PersistedDiffsSpec {
    /// Parse from this specification.
    pub fn parse(self) -> PersistedDiffManager {
        let diff_infos = self
            .diff_infos
            .into_iter()
            .map(PersistedDiffFileInfoSpec::parse)
            .collect();
        let is_signed = match self.is_signed {
            true => PersistedDiffRecordSource::Signed,
            false => PersistedDiffRecordSource::Loaded,
        };
        PersistedDiffManager::for_existing_diffs(
            is_signed,
            self.next_idx,
            self.restore_base_idx,
            diff_infos,
        )
    }

    /// Build into this specification.
    fn build_loaded(loaded_diffs: &PersistedDiffManager) -> Self {
        Self {
            is_signed: false,
            next_idx: loaded_diffs.next_idx(),
            restore_base_idx: loaded_diffs.first_diff_to_apply_on_restore(),
            diff_infos: loaded_diffs
                .diffs()
                .iter()
                .map(PersistedDiffFileInfoSpec::build)
                .collect(),
        }
    }

    /// Build into this specification.
    fn build_signed(signed_diffs: &PersistedDiffManager) -> Self {
        Self {
            is_signed: true,
            next_idx: signed_diffs.next_idx(),
            restore_base_idx: signed_diffs.first_diff_to_apply_on_restore(),
            diff_infos: signed_diffs
                .diffs()
                .iter()
                .map(PersistedDiffFileInfoSpec::build)
                .collect(),
        }
    }
}

/// Information a single persisted diff.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PersistedDiffFileInfoSpec {
    id: usize,
    path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    loaded_serial: Option<Serial>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_serial: Option<Serial>,
}

impl PersistedDiffFileInfoSpec {
    /// Parse from this specification.
    fn parse(self) -> PersistedDiffFileInfo {
        PersistedDiffFileInfo::new(
            self.id,
            self.path,
            self.loaded_serial
                .map(|s| domain::new::base::SoaSerial::from(s.0)),
            self.signed_serial
                .map(|s| domain::new::base::SoaSerial::from(s.0)),
        )
    }

    /// Build into this specification.
    fn build(info: &PersistedDiffFileInfo) -> Self {
        Self {
            id: info.id(),
            path: info.path().to_path_buf(),
            loaded_serial: info.loaded_serial().map(|s| Serial(s.into())),
            signed_serial: info.signed_serial().map(|s| Serial(s.into())),
        }
    }
}
