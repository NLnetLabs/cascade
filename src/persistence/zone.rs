//! Zone-specific persistence management.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

use bytes::Bytes;
use camino::Utf8PathBuf;
use cascade_zonedata::DiffData;
use domain::{base::Name, new::base::SoaSerial};
use tracing::{debug, error, info, trace, trace_span, warn};

use crate::{
    center::Center,
    persistence::{
        compact::compact,
        persist::{persist_loaded, persist_signed, persist_to_file_from_parts},
    },
    util::BackgroundTasks,
    zone::{
        LoadedInstance, SignedInstance, SignedInstanceId, Zone, ZoneHandle, ZoneState,
        instance::{LostUpcomingInstance, ObsoleteInstances, UpcomingInstance},
    },
    zonedata::{LoadedZonePersister, SignedZonePersister, ZoneRestorer},
};

//----------- ZonePersistenceHandle --------------------------------------------

/// A handle for data persistence related operations on a [`Zone`].
pub struct ZonePersistenceHandle<'a> {
    /// The zone being operated on.
    pub zone: &'a Arc<Zone>,

    /// The locked zone state.
    pub state: &'a mut ZoneState,

    /// Cascade's global state.
    pub center: &'a Arc<Center>,
}

impl ZonePersistenceHandle<'_> {
    /// Access the generic [`ZoneHandle`].
    pub const fn zone(&mut self) -> ZoneHandle<'_> {
        ZoneHandle {
            zone: self.zone,
            state: self.state,
            center: self.center,
        }
    }

    pub(super) fn reset_state_due_to_abandoned_restore(&mut self) {
        self.clear();

        // Mark the persisted instance as obsolete.
        self.state.instances.obsolete_persisted();

        // Forget about the old snapshot, if any.
        self.state.persistence.snapshot_id = None;

        // Remove any already enqueued signing operation that is blocked by
        // the ongoing restore as it will otherwise immediately start once the
        // restore completes.
        self.zone().signer().cancel_enqueued_signing_operations();

        // TODO: self the error?
        let _ = self.zone().save_state_now();
    }

    pub fn clear(&mut self) {
        // Clear the upcoming instance, if any.
        if let Some(instance) = &self.state.instances.upcoming {
            let _ = instance.remove_persistence_files(&self.zone.name, &self.center.config);
        }

        // Clear all obsolete instances.
        let _ = self
            .state
            .instances
            .obsolete
            .remove_persistence_files(&self.zone.name, &self.center.config);

        for file_info in self
            .state
            .persistence
            .loaded_diffs
            .diff_infos
            .iter()
            .chain(self.state.persistence.signed_diffs.diff_infos.iter())
        {
            if file_info.path.exists()
                && file_info
                    .path
                    .starts_with(self.center.config.zone_state_dir.as_std_path())
            {
                info!(
                    "Removing persisted zone data file '{}'",
                    file_info.path.display()
                );
                if let Err(err) = std::fs::remove_file(&file_info.path) {
                    warn!(
                        "Failed to remove persisted zone data file '{}': {err}",
                        file_info.path.display()
                    );
                }
            }
        }
        self.state.persistence.loaded_diffs.clear();
        self.state.persistence.signed_diffs.clear();
        self.state.storage.diffs.clear();
    }

    /// Compact persisted data for the zone.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(zone = %self.zone.name),
    )]
    pub fn start_compaction(&mut self) {
        let zone = self.zone.clone();
        let center = self.center.clone();
        let span = trace_span!("compact");
        self.state
            .persistence
            .ongoing
            .spawn_blocking(span, move || {
                PersistenceState::compact(&center, &zone);
                let mut handle = zone.write_handle(&center);
                handle.state.persistence.ongoing.finish();
            });

        let Some(current) = self.state.instances.current.clone() else {
            trace!("Skipping compaction: no current instance");
            return;
        };
        let Some(snapshot_id) = self.state.persistence.snapshot_id else {
            warn!("Bug: current instance set but no snapshot ID found");
            return;
        };
        if snapshot_id == current.signed.id {
            trace!("Skipping compaction: snapshot is up-to-date");
            return;
        }
        let obsolete = self.state.instances.obsolete.clone();
        let Some(policy) = self.state.policy.clone() else {
            trace!("Skipping compaction: missing policy");
            return;
        };
        let Some(viewer) = self.center.publication_server.viewer(self.zone) else {
            trace!("Skipping compaction: missing publication viewer");
            return;
        };
        let Ok(viewer) = viewer.try_read_owned() else {
            trace!("Skipping compaction: could not lock publication viewer");
            return;
        };
        if viewer.read().is_none() {
            trace!("Skipping compaction: publication viewer appears empty");
            return;
        }
        let zone = self.zone.clone();
        let center = self.center.clone();
        let span = trace_span!("compact");
        self.state
            .persistence
            .ongoing
            .spawn_blocking(span, move || {
                let mut handle = compact(
                    &zone,
                    &center,
                    viewer.read().unwrap(),
                    &policy,
                    &current,
                    &obsolete,
                    snapshot_id,
                );
                handle.state.persistence.ongoing.finish();
            });
    }

    /// Begin restoring data for the zone.
    ///
    /// A background task will be spawned to restore the zone's data (for both
    /// the loaded and signed instances).
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(zone = %self.zone.name),
    )]
    pub fn start_restore(&mut self, restorer: ZoneRestorer) {
        let zone = self.zone.clone();
        let center = self.center.clone();
        let span = trace_span!("restore");
        let policy = self.state.policy.clone().unwrap();
        let persisted = self.state.instances.persisted.clone();
        let obsolete = self.state.instances.obsolete.clone();
        let snapshot_id = self.state.persistence.snapshot_id;
        self.state
            .persistence
            .ongoing
            .spawn_blocking(span, move || {
                let mut handle = super::restore(
                    &zone,
                    &center,
                    restorer,
                    &policy,
                    persisted.as_ref(),
                    &obsolete,
                    snapshot_id,
                );
                handle.state.persistence.ongoing.finish();
            });
    }

    /// Begin persisting a loaded zone instance.
    ///
    /// A background task will be spawned to perform the provided zone
    /// persistence and transition to the next state.
    #[tracing::instrument(
        level = "trace",
        skip_all,
        fields(zone = %self.zone.name),
    )]
    pub fn start_loaded_persistence(&mut self, persister: LoadedZonePersister) {
        let current = self
            .state
            .instances
            .current
            .as_ref()
            .map(|i| &i.loaded)
            .cloned();
        let upcoming = self
            .state
            .instances
            .upcoming
            .as_ref()
            .and_then(|i| i.loaded.as_ref())
            .unwrap()
            .clone();

        let zone = self.zone.clone();
        let center = self.center.clone();
        let span = trace_span!("loaded_persistence");
        self.state
            .persistence
            .ongoing
            .spawn_blocking(span, move || {
                persist_loaded(&zone, &center, current.as_ref(), &upcoming);
                let persisted = persister.mark_complete();

                // NOTE: The outer function, which is spawning the background
                // task, has a lock of the zone state. Thus, the following lock
                // cannot be taken until the outer function terminates.
                let mut handle = zone.write_handle(&center);
                handle.get().start_new_sign(persisted);
                handle.state.persistence.ongoing.finish();
            });
    }

    /// Begin persisting a signed zone instance.
    ///
    /// A background task will be spawned to perform the provided zone
    /// persistence and transition to the next state.
    #[tracing::instrument(
        level = "trace",
        skip_all,
        fields(zone = %self.zone.name),
    )]
    pub fn start_signed_persistence(&mut self, persister: SignedZonePersister) {
        let current = self
            .state
            .instances
            .current
            .as_ref()
            .map(|i| &i.signed)
            .cloned();
        let upcoming = self.state.instances.upcoming.clone().unwrap();

        let zone = self.zone.clone();
        let center = self.center.clone();
        let span = trace_span!("signed_persistence");
        self.state
            .persistence
            .ongoing
            .spawn_blocking(span, move || {
                persist_signed(&zone, &center, current.as_ref(), &upcoming);
                let persisted = persister.mark_complete();

                // NOTE: The outer function, which is spawning the background
                // task, has a lock of the zone state. Thus, the following lock
                // cannot be taken until the outer function terminates.
                let mut handle = zone.write_handle(&center);

                handle.get().finish_signed_persistence(persisted);

                handle.state.persistence.ongoing.finish();
            });
    }
}

//----------- PersistenceState -----------------------------------------------

/// State related to data persistence for a zone.
///
/// Each zone consists of records from the loaded zone and, once signed,
/// changes in the set of records that result from signing.
///
/// Each time a zone is reloaded from the source records may change resulting
/// in a loaded diff. Each time a zone is (re)signed records that were created
/// by the last signing operation may be changed resulting in a signed diff.
///
/// The set of loaded and signed diffs are each stored in two sets of files
/// per zone, the loaded set and the signed set. The first file in each set
/// is a diff against nothing aka a snapshot. Each subsequent file is a diff
/// against the previous file.
#[derive(Debug)]
pub struct PersistenceState {
    /// Ongoing persist/restore operations.
    pub ongoing: BackgroundTasks,

    /// The ID of an instance whose snapshot has been persisted to disk.
    ///
    /// If this is [`Some`], snapshots of the loaded and signed instance have
    /// been persisted to disk. When Cascade restarts, they will be used to
    /// restore zone data. The field is cleared if the snapshots are unusable.
    pub snapshot_id: Option<SignedInstanceId>,

    /// Metadata about the persisted loaded zone data files for a zone.
    pub loaded_diffs: PersistedDiffManager,

    /// Metadata about the persisted signed zone data files for a zone.
    pub signed_diffs: PersistedDiffManager,
}

impl PersistenceState {
    pub fn compact(center: &Arc<Center>, zone: &Arc<Zone>) {
        // Is the zone available at the publication server? We need to read
        // from that view so that we can update the zone snapshot files on
        // disk so we can't do anything while Cascade is still starting up
        // and hasn't yet assigned the viewer or for a zone that hasn't been
        // published yet.
        let Some(viewer) = center.publication_server.viewer(zone) else {
            trace!(
                "Ignoring compaction request for zone '{}': no publication viewer available",
                zone.name
            );
            return;
        };

        let mut state = zone.write(center);

        let Some(ref policy) = state.policy else {
            trace!(
                "Ignoring compaction request for zone '{}': no policy available",
                zone.name
            );
            return;
        };

        // Grab some values that we need then release the state lock.
        let max_diffs = policy.server.outbound.max_diffs;
        // The number of actual diffs is one less than the set of diff paths
        // as the first path is to the snapshot, not to a diff.
        let num_signed_diffs = state.persistence.signed_diffs.len().saturating_sub(1);
        let loaded_snapshot_path = state.persistence.loaded_diffs.diff_infos.first().cloned();
        let signed_snapshot_path = state.persistence.signed_diffs.diff_infos.first().cloned();

        // Is compaction needed? Compare the allowed number of diffs to the
        // actual number of persisted diffs. For that we need a policy, which
        // the zone _should_ have. If not, abort.
        trace!(
            "Checking if compaction is needed for zone '{}': {num_signed_diffs} > {max_diffs}",
            zone.name
        );
        if num_signed_diffs <= max_diffs {
            return;
        }

        debug!(
            "Compacting persisted diffs for zone '{}' with {} diffs > {} max diffs",
            zone.name, num_signed_diffs, max_diffs
        );
        let num_diffs_to_remove = num_signed_diffs - max_diffs;
        let loaded_snapshot_path = &loaded_snapshot_path.unwrap().path;
        let signed_snapshot_path = &signed_snapshot_path.unwrap().path;

        // Get access to the published records for the zone, so that we can
        // write new loaded and signed snapshot files to disk.
        let Ok(viewer) = viewer.try_read() else {
            return;
        };

        let Some(reader) = viewer.read() else { return };

        // TODO: The steps below if interrupted (e.g. by crash, OOM
        // kill, system failure or power outage) could lead to zone data
        // corruption on restore. One possible solution could be to write
        // persisted records for a zone to a directory specific to that
        // zone, and during compaction create a new directory with all
        // the necessary data then update in state on disk the path to
        // the directory to use to be the new directory and delete the
        // old directory.
        debug!(
            "Writing loaded zone snapshot to {}",
            loaded_snapshot_path.display()
        );
        persist_to_file_from_parts(
            loaded_snapshot_path,
            None,
            reader.loaded().soa().clone(),
            [].iter(),
            reader.loaded().regular_records().iter(),
        );

        debug!(
            "Writing new signed zone snapshot to {}",
            signed_snapshot_path.display()
        );
        persist_to_file_from_parts(
            signed_snapshot_path,
            None,
            reader.soa().clone(),
            [].iter(),
            reader.generated_records().iter(),
        );

        // Now that we have re-written the snapshots using the latest
        // published version of the zone we don't need any of the on-disk
        // persisted diffs that were previously applied on top of the old
        // snapshot to re-create the zone.
        //
        // We might still however need some of those on-disk diffs so that
        // we can reload them on startup to be able to serve them as IXFR
        // diffs to downstream nameservers.
        //
        // Check which ones we can delete and after deleting them update
        // our record of the first on-disk diff file that should be
        // applied on top of the updated snapshot.

        // Remove the first N oldest signed diffs and their corresponding
        // loaded diffs. Skip the first "diff" as it is the snapshot, not
        // a diff.
        let mut idx = 0;
        let mut loaded_serials_to_remove = vec![];
        state
            .persistence
            .signed_diffs
            .diff_infos
            .retain(|diff_info| {
                // Keep only the snapshot and diffs newer than the
                // ones to remove.
                let keep = idx == 0 || idx > num_diffs_to_remove;
                trace!("Compaction for zone '{}': removing {num_diffs_to_remove} diffs: retain diff #{idx}: {keep}", zone.name);
                idx += 1;

                if !keep {
                    // Remove the corresponding loaded diff.
                    if let Some(loaded_serial) = diff_info.loaded_serial {
                        loaded_serials_to_remove.push(loaded_serial);
                    }
                    if let Err(err) = std::fs::remove_file(&diff_info.path) {
                        warn!(
                            "Failed to remove persisted zone data file '{}' while compacting zone '{}': {err}",
                            zone.name, diff_info.path.display()
                        );
                    }
                }
                keep
            });

        // Remove the corresponding loaded diffs.
        for loaded_serial in loaded_serials_to_remove {
            if let Some(found_item) = state
                .persistence
                .loaded_diffs
                .diffs()
                .iter()
                .find(|item| item.loaded_serial == Some(loaded_serial))
                .cloned()
            {
                trace!(
                    "Compaction for zone '{}': removing loaded diff for loaded serial {loaded_serial}",
                    zone.name
                );
                let _ = state
                    .persistence
                    .loaded_diffs
                    .diff_infos
                    .remove(&found_item);
                if let Err(err) = std::fs::remove_file(&found_item.path) {
                    warn!(
                        "Failed to remove persisted zone data file '{}' while compacting zone '{}': {err}",
                        zone.name,
                        found_item.path.display()
                    );
                }
            }
        }

        // As we may have folded diffs into the snapshot, upon next
        // restoration the first diff to apply to the snapshot is no
        // longer the first after the snapshot but the first after
        // we skip diffs that have been retained for responding to IXFR
        // requests but are now part of the snapshot.
        //
        // Update the index of the first diff to apply on restore to
        // account for the compaction done above.
        state
            .persistence
            .loaded_diffs
            .first_diff_to_apply_on_restore = state.persistence.loaded_diffs.len();
        state
            .persistence
            .signed_diffs
            .first_diff_to_apply_on_restore = state.persistence.signed_diffs.len();
        trace!(
            "Compaction complete: next_idx: loaded={}, signed={}, restore_base_idx: loaded={}, signed={}",
            state.persistence.loaded_diffs.next_uniqifier,
            state.persistence.signed_diffs.next_uniqifier,
            state
                .persistence
                .loaded_diffs
                .first_diff_to_apply_on_restore,
            state
                .persistence
                .signed_diffs
                .first_diff_to_apply_on_restore
        );
    }
}

impl Default for PersistenceState {
    fn default() -> Self {
        Self {
            ongoing: Default::default(),
            snapshot_id: None,
            loaded_diffs: PersistedDiffManager::new(PersistedDiffRecordSource::Loaded),
            signed_diffs: PersistedDiffManager::new(PersistedDiffRecordSource::Signed),
        }
    }
}

//----------- PersistedDiffRecordSource --------------------------------------

/// The source of the persisted diff records.
#[derive(Clone, Copy, Debug)]
pub enum PersistedDiffRecordSource {
    Loaded,
    Signed,
}

//----------- PersistedDiffManager -------------------------------------------

/// Metadata about a related collection of persisted zone data files.
#[derive(Clone, Debug)]
pub struct PersistedDiffManager {
    /// Which kind of data are we storing, loaded or signed?
    record_source: PersistedDiffRecordSource,

    /// A value that when included in the construction of a path for a persisted
    /// file will make that path unique for the zone that this instance of
    /// PersistedDiffManager relates to.
    next_uniqifier: usize,

    /// The index of the first diff_info to apply to the snapshot when restoring.
    ///
    /// After compaction the on-disk diffs that existed must no longer be applied
    /// to the base snapshot as the new snapshot includes them, but we should
    /// still track their paths so that we can load them for use in responding to
    /// IXFR client requests. So we need to remember which index to start applying
    /// diffs to the snapshot from.
    first_diff_to_apply_on_restore: usize,

    /// The collection of persisted data file paths in this set.
    ///
    /// The first entry always refers to a persisted snapshot of the zone records
    /// at a point in time.
    ///
    /// Subsequent entries refer to persisted diffs that should be
    /// applied in sequence to the snapshot upon restore. However, if the
    /// [`Compacter`](crate::persistence::Compacter) has replaced the snapshot
    /// content such that it includes some of the persisted diffs, entries
    /// [1..restore_base_idx] may only be needed to respond to IXFR requests
    /// and must not be used for restoration.
    diff_infos: BTreeSet<PersistedDiffFileInfo>,
}

impl PersistedDiffManager {
    pub fn new(record_source: PersistedDiffRecordSource) -> Self {
        Self {
            record_source,
            next_uniqifier: 0,
            first_diff_to_apply_on_restore: 1,
            diff_infos: BTreeSet::new(),
        }
    }

    pub fn for_existing_diffs(
        record_source: PersistedDiffRecordSource,
        next_uniqifier: usize,
        first_diff_to_apply_on_restore: usize,
        diff_infos: BTreeSet<PersistedDiffFileInfo>,
    ) -> Self {
        Self {
            record_source,
            next_uniqifier,
            first_diff_to_apply_on_restore,
            diff_infos,
        }
    }

    pub fn push(
        &mut self,
        zone: &Arc<Zone>,
        center: &Arc<Center>,
        loaded_serial: Option<SoaSerial>,
        signed_serial: Option<SoaSerial>,
    ) -> PathBuf {
        // Catch issues like https://github.com/NLnetLabs/cascade/issues/825:
        // If both serials are None the diff represents a snapshot which we
        // should only receive if we have no stored diff paths already. We
        // could delete the existing diff_infos entries at this point but that
        // would leave behind any actual diffs at those paths on disk, and
        // if we are wrong we will interfere with normal Cascade operation by
        // discarding diff paths that we should not be discarding. So we can't
        // handle this heere and should never get into this state so just
        // abort as something is seriously wrong.
        assert!(
            self.diff_infos.is_empty() || loaded_serial.is_some() || signed_serial.is_some(),
            "Pushed diff should either be a snapshot or related to a prior diff (# diff infos={}, loaded serial: {loaded_serial:?}, signed serial: {signed_serial:?})",
            self.diff_infos.len()
        );

        let zone_name = &zone.name;
        let data_file_type = match self.record_source {
            PersistedDiffRecordSource::Loaded => "loaded",
            PersistedDiffRecordSource::Signed => "signed",
        };

        let path = center
            .config
            .zone_state_dir
            .join(format!(
                "{zone_name}.{data_file_type}.{}",
                self.next_uniqifier
            ))
            .into_std_path_buf();
        let file_info = PersistedDiffFileInfo::new(
            self.next_uniqifier,
            path.clone(),
            loaded_serial,
            signed_serial,
        );

        trace!(
            "Pushing diff with loaded serial {loaded_serial:?} and signed serial {signed_serial:?} for zone '{}' with path '{}'",
            zone.name,
            path.display()
        );
        assert!(self.diff_infos.insert(file_info));
        self.next_uniqifier = self.next_uniqifier.checked_add(1).unwrap();

        path
    }

    pub fn cleanup(&mut self, serial: Option<SoaSerial>) {
        // If no serial number is provided we can only cleanup the initial
        // snapshot, and we should only do that if we have only a snapshot
        // and no diffs.
        let is_snapshot_only = self.diff_infos.len() == 1;
        assert!(!self.is_empty());
        assert!(is_snapshot_only || serial.is_some());

        // We can't just remove a diff out of the middle of a sequence,
        // we can only cleanup the last diff. If it's a snapshot we are
        // cleaning up that should be the last entry, we can't orphan diffs
        // by removing the snapshot they apply to.
        let last = self.diff_infos.pop_last().unwrap();
        if is_snapshot_only {
            // In the case of removing a snapshot, set next_idx back to 0
            // so that the snapshot is always numbered 0. Nothing should
            // depend on this but it just feels a bit nicer to see 0 in the
            // filename of the snapshot and know that that should be the
            // snapshot.
            // TODO: Maybe we should separate out snapshot files from diff
            // files.
            self.next_uniqifier = 0;
        } else {
            // When removing a diff the specified serial must match that of
            // the last diff that we have.
            assert_eq!(last.loaded_serial, serial);
        }

        trace!(
            "Removing persisted zone data file '{}' for cleaned serial {serial:?}",
            last.path.display()
        );
        if let Err(err) = std::fs::remove_file(&last.path) {
            warn!(
                "Unable to cleanup persisted data for serial {serial:?} by deleting '{}': {err}",
                last.path.display()
            );
        }
    }

    pub fn clear(&mut self) {
        self.diff_infos.clear();
        self.next_uniqifier = 0;
        self.first_diff_to_apply_on_restore = 1;
    }

    pub fn is_empty(&self) -> bool {
        self.diff_infos.is_empty()
    }

    pub fn next_idx(&self) -> usize {
        self.next_uniqifier
    }

    pub fn diffs(&self) -> &BTreeSet<PersistedDiffFileInfo> {
        &self.diff_infos
    }

    pub fn len(&self) -> usize {
        self.diff_infos.len()
    }

    pub fn first_diff_to_apply_on_restore(&self) -> usize {
        self.first_diff_to_apply_on_restore
    }
}

//----------- PersistedZoneDataFileInfo --------------------------------------

/// Information about a single persisted zone data file.
#[derive(Clone, Debug)]
pub struct PersistedDiffFileInfo {
    id: usize,

    /// The location on disk where the zone data file exists.
    path: PathBuf,

    /// The loaded serial number that the data file relates to.
    ///
    /// This can be None for a signed diff resulting from changes only to the
    /// signed zone, or for an initial snapshot of a loaded zone.
    ///
    /// TODO: This is fundamentally broken because we support reloading of
    /// zone files from disk when records have been changed but the SOA serial
    /// has not been bumped, which in turn means that there can be newer
    /// versions of a loaded zone but without a change in serial number, so
    /// storing diffs by serial number isn't safe as the serial number doesn't
    /// uniquely identify the version of the _loaded_ zone.
    loaded_serial: Option<SoaSerial>,

    /// The signed serial number that the data file relates to.
    ///
    /// This can be none for a loaded diff.
    signed_serial: Option<SoaSerial>,
}

impl PersistedDiffFileInfo {
    pub fn new(
        id: usize,
        path: PathBuf,
        loaded_serial: Option<SoaSerial>,
        signed_serial: Option<SoaSerial>,
    ) -> Self {
        Self {
            id,
            path,
            loaded_serial,
            signed_serial,
        }
    }

    pub fn id(&self) -> usize {
        self.id
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn loaded_serial(&self) -> Option<SoaSerial> {
        self.loaded_serial
    }

    pub fn signed_serial(&self) -> Option<SoaSerial> {
        self.signed_serial
    }
}

impl PartialEq for PersistedDiffFileInfo {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for PersistedDiffFileInfo {}

impl PartialOrd for PersistedDiffFileInfo {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PersistedDiffFileInfo {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.id.cmp(&other.id)
    }
}

//----------- IxfrZoneDiffs --------------------------------------------------

/// The set of diffs for a single zone, to be used to serve IXFR responses
/// from the publication server to clients.
///
/// Note: These diffs are not used to serve IXFR responses from review servers
/// to clients as during review the current diff is already available to the
/// review server via the current state of the zone storage state machine.
///
/// A new diff is added to this set once the loaded or signed change to the
/// zone is approved at a pipeline review stage.
///
/// Loaded and signed diffs are stored separetely, as they are produced
/// separately. In order to reply to an IXFR request both the signed diff
/// and the loaded diff that corresponds to it, if any, are needed. There is
/// therefore a relationship between signed diffs and loaded diffs.
///
/// Diffs are added at three separate moments in the zone pipeline lifecycle:
///
/// - loaded diff without signed diff: a change to the loaded part of the zone
///   was approved but the pipeline has not yet progressed as far as changing
///   and approving the signed part of the zone.
///
/// - loaded diff and signed diff: a change to the loaded part of the zone
///   was approved and the pipeline progressed to also updating the signed part
///   of the zone to correspond to the loaded zone changes and those signed
///   changes were also approved.
///
/// - signed diff without loaded diff: a change to the signed part of the zone
///   was approved without any change to the loaded part of the zone, e.g.
///   because the signer policy settings were changed or the zone had to be
///   re-signed using new keys or because signatures nearing expiration had to
///   be regenerated.
///
/// The diffs should form a continuous chain, with one diff moving from SOA
/// serial N to N+1 and the next diff moving from N+1 to N+2. The chain should
/// begin at the SOA serial that the client currently has, and continue up to
/// and including the SOA serial of the latest published version of the zone.
///
/// For signed diffs finding the right diff to serve is easy as the SOA
/// serial of the signed zone corresponds to the SOA serial provided by the
/// client. For loaded diffs however they contain the loaded serial number
/// which may differ to that of the signed serial number (not in the case of
/// 'keep' serial policy however). As we receive the loaded and signed diffs
/// at different moments in the zone pipeline lifecycle we need to keep track
/// when receiving a signed diff of which loaded SOA serial the signed diff
/// relates to, so that we can later serve them together.
///
/// To ensure memory usage can be controlled diffs can be "trimmed" discarding
/// older diffs if the total number or size of the diffs exceeds configured
/// bounds.
#[derive(Default)]
pub struct IxfrZoneDiffs {
    /// Diffs in the loaded part of the zone from one serial number to
    /// another. Indexed by the serial number being removed from the loaded
    /// zone the diff belongs to.
    loaded_diffs: BTreeMap<u32, Arc<DiffData>>,

    /// Diffs in the signed part of the zone from one serial number to
    /// another, along with the serial number being removed from the
    /// loaded diff they correspond to (if any, as a re-signed zone has no
    /// corresponding change in the loaded zone). Indexed by the serial number
    /// being removed from the the signed zone the diff belongs to.
    signed_diffs: BTreeMap<u32, RelatedSignedDiff>,
}

impl IxfrZoneDiffs {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn clear(&mut self) {
        self.loaded_diffs.clear();
        self.signed_diffs.clear();
    }

    pub fn num_loaded_diffs(&self) -> usize {
        self.loaded_diffs.len()
    }

    pub fn num_signed_diffs(&self) -> usize {
        self.signed_diffs.len()
    }

    pub fn store_loaded_diff(&mut self, diff: Arc<DiffData>) {
        let from_serial = diff.removed_soa.as_ref().map(|s| s.rdata.serial).unwrap();
        let to_serial = diff.added_soa.as_ref().map(|s| s.rdata.serial).unwrap();
        let old = self.loaded_diffs.insert(from_serial.into(), diff);
        log_stored_diff("loaded", old.is_some(), from_serial, to_serial);
        // TODO: Ideally we would invoke self.trim() here but we lack the
        // necessary information to do so.
    }

    pub fn store_signed_diff(&mut self, mut loaded_serial: Option<SoaSerial>, diff: Arc<DiffData>) {
        let from_serial = diff.removed_soa.as_ref().map(|s| s.rdata.serial).unwrap();
        let to_serial = diff.added_soa.as_ref().map(|s| s.rdata.serial).unwrap();

        // Do we actually have a diff from the given removed loaded SOA
        // serial? We won't have one if the loaded zone has never changed.
        if let Some(serial) = loaded_serial
            && !self.loaded_diffs.contains_key(&serial.get())
        {
            // Don't store a reference to a loaded diff that we don't have.
            loaded_serial = None;
        }

        let related_diff = RelatedSignedDiff::new(diff, loaded_serial);
        let old = self.signed_diffs.insert(from_serial.into(), related_diff);
        log_stored_diff("signed", old.is_some(), from_serial, to_serial);
        // TODO: Ideally we would invoke self.trim() here but we lack the
        // necessary information to do so.
    }

    pub fn get(&self, from_serial: SoaSerial) -> Vec<(Arc<DiffData>, Arc<DiffData>)> {
        let mut diffs = vec![];

        let mut wanted_from: u32 = from_serial.into();
        while let Some(signed_related_diff) = self.signed_diffs.get(&wanted_from) {
            let loaded_diff = if let Some(loaded_serial) = signed_related_diff.related_loaded_serial
            {
                self.loaded_diffs
                    .get(&loaded_serial)
                    .cloned()
                    // We really should have the diff
                    .unwrap()
            } else {
                // No loaded diff is associated with this signed diff, so
                // use an empty diff
                Default::default()
            };

            // Update wanted_from so that on the next iteration of the loop we
            // fetch the diff that removes the SOA serial that this diff adds.
            wanted_from = signed_related_diff
                .diff
                .added_soa
                .as_ref()
                .unwrap()
                .rdata
                .serial
                .into();

            diffs.push((loaded_diff, signed_related_diff.diff.clone()));
        }

        diffs
    }

    pub fn trim(&mut self, max_diffs: usize, max_size: usize) {
        // First check and trim excess diffs.
        let num_signed_diffs = self.num_signed_diffs();
        debug!(
            "Checking for diffs to discard: {num_signed_diffs} signed diffs > max_diffs ({max_diffs})?"
        );
        if num_signed_diffs > max_diffs {
            // Prune the oldest diffs so that we end up storing no more than
            // max_diffs signed diffs.
            let num_diffs_to_prune = num_signed_diffs - max_diffs;
            debug!("Discarding {num_diffs_to_prune} in-memory diffs");
            for _ in 0..num_diffs_to_prune {
                let _ = self.discard_first_diff_pair();
            }
        }

        // Next trim enough diffs to bring the total number of RRs stored
        // under the specified limit.
        let loaded_diff_sizes = self
            .loaded_diffs
            .values()
            .map(Self::calc_diff_size)
            .collect::<Vec<usize>>();
        let signed_diff_sizes = self
            .signed_diffs
            .values()
            .map(|rd| Self::calc_diff_size(&rd.diff))
            .collect::<Vec<usize>>();
        let mut total_rr_count =
            loaded_diff_sizes.iter().sum::<usize>() + signed_diff_sizes.iter().sum::<usize>();

        debug!("Checking for diffs to discard: {total_rr_count} RRs > max_size ({max_size}) RRs??");
        while total_rr_count > max_size {
            if let Some((loaded_diff, signed_diff)) = self.discard_first_diff_pair() {
                total_rr_count -= Self::calc_diff_size(&signed_diff);
                if let Some(loaded_diff) = loaded_diff {
                    total_rr_count -= Self::calc_diff_size(&loaded_diff);
                }
                debug!("Discarded in-memory diff: updated total RR count = {total_rr_count}");
            } else {
                break;
            }
        }
    }

    fn discard_first_diff_pair(&mut self) -> Option<(Option<Arc<DiffData>>, Arc<DiffData>)> {
        if let Some(e) = self.signed_diffs.first_entry() {
            trace!("Discarding in-memory signed diff for serial {}", e.key());
            let RelatedSignedDiff {
                diff,
                related_loaded_serial,
            } = e.remove();
            if let Some(loaded_serial) = related_loaded_serial {
                trace!("Discarding related in-memory loaded diff for serial {loaded_serial}");
                let loaded_diff = self.loaded_diffs.remove(&loaded_serial);
                Some((loaded_diff, diff))
            } else {
                Some((None, diff))
            }
        } else {
            None
        }
    }

    fn calc_diff_size(diff: &Arc<DiffData>) -> usize {
        diff.removed_soa.as_ref().map(|_| 1).unwrap_or(0)
            + diff.added_soa.as_ref().map(|_| 1).unwrap_or(0)
            + diff.removed_records.len()
            + diff.added_records.len()
    }
}

impl std::fmt::Display for IxfrZoneDiffs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, (key, diff)) in self.loaded_diffs.iter().enumerate() {
            let from = diff.removed_soa.as_ref().map(|s| s.rdata.serial);
            let to = diff.added_soa.as_ref().map(|s| s.rdata.serial);
            writeln!(
                f,
                "IxfrZoneDiffs: loaded #{i}: serial (diff key {key}) -{from:?}+{to:?} (-{}+{} records)",
                diff.removed_records.len(),
                diff.added_records.len(),
            )?;
        }

        for (i, (key, related_signed_diff)) in self.signed_diffs.iter().enumerate() {
            let diff = &related_signed_diff.diff;
            let loaded_serial = &related_signed_diff.related_loaded_serial;

            let from = diff.removed_soa.as_ref().map(|s| s.rdata.serial);
            let to = diff.added_soa.as_ref().map(|s| s.rdata.serial);
            writeln!(
                f,
                "IxfrZoneDiffs: signed #{i}: serial (diff key {key}, loaded serial {loaded_serial:?}) -{from:?}+{to:?} (-{}+{} records)",
                diff.removed_records.len(),
                diff.added_records.len(),
            )?;
        }

        std::fmt::Result::Ok(())
    }
}

fn log_stored_diff(r#type: &'static str, updating: bool, from: SoaSerial, to: SoaSerial) {
    if updating {
        trace!("Updating existing IXFR in-memory diff for SOA {type} serial -{from:?}:+{to:?}");
    } else {
        trace!("Storing IXFR in-memory diff for SOA {type} serial -{from:?}:+{to:?}");
    }
}

//------------ RelatedSignedDiff ---------------------------------------------

struct RelatedSignedDiff {
    /// The signed diff.
    pub diff: Arc<DiffData>,

    /// The removed serial number of the loaded diff that this signed diff
    /// relates to, if any.
    pub related_loaded_serial: Option<u32>,
}

impl RelatedSignedDiff {
    fn new(diff: Arc<DiffData>, loaded_serial: Option<SoaSerial>) -> Self {
        Self {
            diff,
            related_loaded_serial: loaded_serial.map(Into::into),
        }
    }
}

//----------- Instances --------------------------------------------------------

impl UpcomingInstance {
    /// Remove persistence files associated with this instance.
    pub fn remove_persistence_files(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> std::io::Result<()> {
        // TODO: Propagate error information **without short-circuiting**.
        if let Some(loaded) = &self.loaded {
            let _ = loaded.remove_persistence_files(zone_name, config);
        }
        if let Some(signed) = &self.signed {
            let _ = signed.remove_persistence_files(zone_name, config);
        }
        Ok(())
    }
}

impl ObsoleteInstances {
    /// Remove persistence files associated with this instance.
    pub fn remove_persistence_files(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> std::io::Result<()> {
        // TODO: Propagate error information **without short-circuiting**.
        for is in &self.per_load {
            let _ = is.loaded.remove_persistence_files(zone_name, config);
            for i in &is.signed {
                let _ = i.remove_persistence_files(zone_name, config);
            }
        }
        for i in &self.latest_signed {
            let _ = i.remove_persistence_files(zone_name, config);
        }
        Ok(())
    }
}

impl LostUpcomingInstance {
    /// Remove persistence files associated with this instance.
    pub fn remove_persistence_files(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> std::io::Result<()> {
        // TODO: Propagate error information **without short-circuiting**.
        if let Some(loaded) = &self.loaded {
            let _ = loaded.remove_persistence_files(zone_name, config);
        }
        if let Some(signed) = &self.signed {
            let _ = signed.remove_persistence_files(zone_name, config);
        }
        Ok(())
    }
}

impl LoadedInstance {
    /// Remove persistence files associated with this instance.
    pub fn remove_persistence_files(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> std::io::Result<()> {
        for path in [
            self.diff_into_next_path(zone_name, config),
            self.diff_from_prev_path(zone_name, config),
            self.snapshot_path(zone_name, config),
        ] {
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    debug!(%path, "Removed persistence file");
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    trace!(%path, "Persistence file does not exist");
                }
                Err(err) => {
                    error!(%path, "Persistence file could not be removed: {err}");
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// The path to the persisted prev-diff file, if any.
    ///
    /// If the diff *from this instance to the succeeding one* has been
    /// persisted, it will be stored at this path.
    pub fn diff_into_next_path(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> Utf8PathBuf {
        let mut path = config
            .zone_state_dir
            .join(self.persistence_basename(zone_name))
            .into_string();
        path.push_str(".into-next.diff");
        path.into()
    }

    /// The path to the persisted diff file from the preceding instance.
    ///
    /// If the diff *from the preceding instance to this one* has been
    /// persisted, it will be stored at this path.
    pub fn diff_from_prev_path(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> Utf8PathBuf {
        let mut path = config
            .zone_state_dir
            .join(self.persistence_basename(zone_name))
            .into_string();
        path.push_str(".from-prev.diff");
        path.into()
    }

    /// The path to the persisted snapshot at this instance, if any.
    ///
    /// If a snapshot for this instance has been persisted, it will be stored
    /// at this path.
    pub fn snapshot_path(&self, zone_name: &Name<Bytes>, config: &crate::Config) -> Utf8PathBuf {
        let mut path = config
            .zone_state_dir
            .join(self.persistence_basename(zone_name))
            .into_string();
        path.push_str(".snapshot");
        path.into()
    }

    /// A base name for persisted files for this instance.
    pub fn persistence_basename(&self, zone_name: &Name<Bytes>) -> String {
        format!("{zone_name}.L{}-SOA{}", self.id.0, self.serial().get())
    }
}

impl SignedInstance {
    /// Remove persistence files associated with this instance.
    pub fn remove_persistence_files(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> std::io::Result<()> {
        for path in [
            self.diff_into_next_path(zone_name, config),
            self.diff_from_prev_path(zone_name, config),
            self.snapshot_path(zone_name, config),
        ] {
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    debug!(%path, "Removed persistence file");
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    trace!(%path, "Persistence file does not exist");
                }
                Err(err) => {
                    error!(%path, "Persistence file could not be removed: {err}");
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// The path to the persisted prev-diff file, if any.
    ///
    /// If the diff *from this instance to the succeeding one* has been
    /// persisted, it will be stored at this path.
    pub fn diff_into_next_path(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> Utf8PathBuf {
        let mut path = config
            .zone_state_dir
            .join(self.persistence_basename(zone_name))
            .into_string();
        path.push_str(".into-next.diff");
        path.into()
    }

    /// The path to the persisted diff file from the preceding instance.
    ///
    /// If the diff *from the preceding instance to this one* has been
    /// persisted, it will be stored at this path.
    pub fn diff_from_prev_path(
        &self,
        zone_name: &Name<Bytes>,
        config: &crate::Config,
    ) -> Utf8PathBuf {
        let mut path = config
            .zone_state_dir
            .join(self.persistence_basename(zone_name))
            .into_string();
        path.push_str(".from-prev.diff");
        path.into()
    }

    /// The path to the persisted snapshot at this instance, if any.
    ///
    /// If a snapshot for this instance has been persisted, it will be stored
    /// at this path.
    pub fn snapshot_path(&self, zone_name: &Name<Bytes>, config: &crate::Config) -> Utf8PathBuf {
        let mut path = config
            .zone_state_dir
            .join(self.persistence_basename(zone_name))
            .into_string();
        path.push_str(".snapshot");
        path.into()
    }

    /// A base name for persisted files for this instance.
    pub fn persistence_basename(&self, zone_name: &Name<Bytes>) -> String {
        format!(
            "{zone_name}.L{}-S{}-SOA{}",
            self.id.0.0,
            self.id.1,
            self.serial().get()
        )
    }
}
