# Changelog

<!-- Changelog template (remove empty sections on release of a version)
## Unreleased version

Released yyyy-mm-dd.

### Breaking changes
### New
### Bug fixes
### Other changes
### Documentation improvements
### Known issues
### Acknowledgements
-->

## 0.1.0-beta9 'Rosa & Rita'

Released 2026-12-11.

### New

- Re-parallelize full zone signing. ([#630] by @bal-e and @Phlip-NLnetLabs)

  The previous implementation of parallelized full-zone signing was found to be
  incorrect and was disabled in the beta1 release. It has now been restored with
  corrected logic and thorough tests.

- Verify the policy settings for DNSKEY/CDS/CDNSKEY signature lifetimes and
  fail if they are invalid. ([#1053] by @Philip-NLnetLabs)

### Bug fixes

- Support ECDSAP256SHA256 with real KMIP servers. ([#986] by @ximon18)

- Identify zones for persistence by internal IDs instead of SOA serials, so that
  loaded zones whose contents change without SOA serial changes can be persisted
  and restored correctly. ([#1036] by @bal-e)

- Allow KMIP keys to be imported when adding a zone even if the containing KMIP
  server is not configured in the zone's policy. ([#1043] by @Philip-NLnetLabs)

### Other changes

- Improved KMIP server compatibility. ([#1054] by @ximon18)

- Rework Cascade's persistence functionality. ([#1022], [#1023], [#1040],
  [#1049], [#1047], [#1050], [#1036], [#1051] by @bal-e)

- Add `ZoneHandle::set_policy()`. ([#1048] by @bal-e)

- Track min-expiration time per zone instance. ([#1031] by @bal-e)

- Speed up integration tests. ([#1021] by @bal-e)

### Documentation improvements

- Improve HSM documentation. ([#1029] by @AlexanderBand, [#1033] by @thgoebel,
  [#1035] by @ximon18)

- Define a threat model. ([#1055], [#1056] by @Phlip-NLnetLabs and @maertsen)

- Rewrite the Architecture page. ([#1042] by @AlexanderBand)

- Expand glossary page. ([#1039] by @AlexanderBand)

### Acknowledgements

Thanks to @bortzmeyer and @thgoebel for providing valuable feedback and
contributing to Cascade!

[#630]: https://github.com/NLnetLabs/cascade/pull/630
[#986]: https://github.com/NLnetLabs/cascade/issues/986
[#1021]: https://github.com/NLnetLabs/cascade/pull/1021
[#1022]: https://github.com/NLnetLabs/cascade/pull/1022
[#1023]: https://github.com/NLnetLabs/cascade/pull/1023
[#1029]: https://github.com/NLnetLabs/cascade/pull/1029
[#1031]: https://github.com/NLnetLabs/cascade/pull/1031
[#1033]: https://github.com/NLnetLabs/cascade/pull/1033
[#1035]: https://github.com/NLnetLabs/cascade/pull/1035
[#1036]: https://github.com/NLnetLabs/cascade/pull/1036
[#1036]: https://github.com/NLnetLabs/cascade/pull/1036
[#1036]: https://github.com/NLnetLabs/cascade/pull/1036
[#1039]: https://github.com/NLnetLabs/cascade/pull/1039
[#1040]: https://github.com/NLnetLabs/cascade/pull/1040
[#1042]: https://github.com/NLnetLabs/cascade/pull/1042
[#1043]: https://github.com/NLnetLabs/cascade/pull/1043
[#1047]: https://github.com/NLnetLabs/cascade/pull/1047
[#1048]: https://github.com/NLnetLabs/cascade/pull/1048
[#1049]: https://github.com/NLnetLabs/cascade/pull/1049
[#1050]: https://github.com/NLnetLabs/cascade/pull/1050
[#1051]: https://github.com/NLnetLabs/cascade/pull/1051
[#1053]: https://github.com/NLnetLabs/cascade/pull/1053
[#1054]: https://github.com/NLnetLabs/cascade/pull/1054
[#1055]: https://github.com/NLnetLabs/cascade/pull/1055
[#1056]: https://github.com/NLnetLabs/cascade/pull/1056

## 0.1.0-beta8 'We have stickers'

Released 2026-11-06.

### New

- The `cascade zone edit` command can be used to change the source and policy
  of zones. ([#906] by @tertsdiepraam and @bal-e)

- Introduce an "attic" and move key manager files there when a zone is removed.
  ([#1011] by @Philip-NLnetLabs)

- Support signing with RSASHA512 and ECDSAP384SHA384 over KMIP. ([#993] by
  @ximon18)

- Support signing with ED25519 and ED448 over KMIP with `cascade-hsm-bridge`.
  ([#993] by @ximon18)

- Implement `cascade zone set-last-signed`, helpful for controlling serial
  numbers generated in the `counter` and `date-counter` policies. ([#1019] by
  @Philip-NLnetLabs)

- Support mTLS authentication for KMIP servers. ([#993] by @ximon18)

### Bug fixes

- Only include the DNSKEY RTYPE in the apex NSEC record if the RRset is present.
  ([#998] by @Philip-NLnetLabs)

- Limit zone history to the latest 1024 items to avoid excessive growth.
  ([#1014] by @bal-e)

- Use more secure file permissions. ([#1018] by @bal-e)

- Verify consistency of RRset TTLs while loading zones, thereby preventing a
  crash during signing. ([#1012] by @bal-e)

### Other changes

- Use Poetry for managing Sphinx for documentation. ([#1010] by @bal-e)

### Documentation improvements

- Cascade logo in the docs. ([#1008] by @AlexanderBand)
- Apply the NLnet Labs documentation theme to Cascade. ([#1020] by
  @AlexanderBand)
- Improve HSM documentation by adding instructions for pure KMIP and expanding
  the instructions for generic PKCS#11 tokens. ([#1035] by @thgoebel)

### Acknowledgements

Thanks to @jpmens, @bortzmeyer, and @thgoebel for testing Cascade and providing
valuable feedback!

[#906]: https://github.com/NLnetLabs/cascade/pull/906
[#993]: https://github.com/NLnetLabs/cascade/pull/993
[#998]: https://github.com/NLnetLabs/cascade/pull/998
[#1008]: https://github.com/NLnetLabs/cascade/pull/1008
[#1010]: https://github.com/NLnetLabs/cascade/pull/1010
[#1011]: https://github.com/NLnetLabs/cascade/pull/1011
[#1012]: https://github.com/NLnetLabs/cascade/pull/1012
[#1014]: https://github.com/NLnetLabs/cascade/pull/1014
[#1018]: https://github.com/NLnetLabs/cascade/pull/1018
[#1019]: https://github.com/NLnetLabs/cascade/pull/1019
[#1020]: https://github.com/NLnetLabs/cascade/pull/1020
[#1035]: https://github.com/NLnetLabs/cascade/pull/1035

## 0.1.0-beta7 'Gezellig'

Released 2026-09-11.

### Breaking changes

- Information about HSMs (previously stored in one file per HSM in
  `kmip-server-state-dir`) is now stored in the global state file.
  ([#967] by @bal-e)

  The `kmip-server-state-dir` configuration option has been removed and the
  default value for `kmip-credentials-store-path` has changed.

- The `--state` option to `cascaded` has been removed, and replaced by a
  `state-file =` option in the configuration file. ([#989] by @bal-e)

- `cascade tsig add` now reads TSIG key data from a file, supporting the NSD,
  BIND, and Knot formats. ([#938] by @withjannisNLnetLabs)

- Zone removal is now only allowed on passive zones in maintenance mode. ([#968]
  by @bal-e)

### New

- Allow omitting NSEC3 opt-out setting in policy. ([#972] by @bal-e)

### Bug fixes

- Fixed bugs that on reload a policy could refer to a non-existant HSM and
  the changes in default HSM to use were not propagated to the key manager.
  ([#964] by @Philip-NLnetLabs)
- In Debian and RPM packages, don't set a home directory for the `cascade` user.
  ([#976] by @ximon18)
- Fix and centralize access control for incoming DNS requests.
  ([#971] by @Philip-NLnetLabs)

### Other changes

- Check that generated man pages are up-to-date in CI. ([#984] by @thgoebel)
- Upgrade to Ploutos v10. ([#977] by @ximon18)
- Use `uv` and support live-building documentation. ([#979] by @thgoebel)
- Unit-test the full zone signer. ([#990] by @bal-e)

### Documentation improvements

- Update `tsig add` documentation on the "NSD" page. ([#983] by
  @withjannisNLnetLabs)
- Update HSM support table. ([#981] by @thgoebel)
- Miscellaneous fixes related to HSM documentation. ([#987] by @ximon18)
- Add a "Creating a Test Zone" section in the "Quick Start" page. ([#980] by
  @thgoebel)
- Add warnings that KMIP client/server cert arguments are stubs. ([#985] by
  @thgoebel)

### Acknowledgements

Thanks to @jpmens, @bortzmeyer and @gryphius for testing Cascade and providing
valuable feedback, and thanks to @thgoebel for his contributions!

[#938]: https://github.com/NLnetLabs/cascade/pull/938
[#964]: https://github.com/NLnetLabs/cascade/pull/964
[#967]: https://github.com/NLnetLabs/cascade/pull/967
[#968]: https://github.com/NLnetLabs/cascade/pull/968
[#971]: https://github.com/NLnetLabs/cascade/pull/971
[#972]: https://github.com/NLnetLabs/cascade/pull/972
[#976]: https://github.com/NLnetLabs/cascade/pull/976
[#977]: https://github.com/NLnetLabs/cascade/pull/977
[#979]: https://github.com/NLnetLabs/cascade/pull/979
[#980]: https://github.com/NLnetLabs/cascade/pull/980
[#981]: https://github.com/NLnetLabs/cascade/pull/981
[#983]: https://github.com/NLnetLabs/cascade/pull/983
[#984]: https://github.com/NLnetLabs/cascade/pull/984
[#985]: https://github.com/NLnetLabs/cascade/pull/985
[#987]: https://github.com/NLnetLabs/cascade/pull/987
[#989]: https://github.com/NLnetLabs/cascade/pull/989
[#990]: https://github.com/NLnetLabs/cascade/pull/990

## 0.1.0-beta6 'Leonard Shelby'

Released 2026-08-13.

### Breaking changes

- Rename `cascaded.service` to `cascade.service` ([#913] by @maertsen). If you
  are using systemd, you will need to refer to `cascade` instead of `cascaded`
  now.

### New

- Purging of excess diffs. ([#657] by @ximon18)
- Show persistence operations in `cascade zone status`. ([#901] by
  @tertsdiepraam)
- Remove persisted zone files when a zone is removed. ([#942] by @ximon18)

### Bug fixes

- Persist the maintenance mode setting. ([#900] by @tertsdiepraam)
- Use IDs to sort persisted diffs instead of file paths. ([#907] by
  @tertsdiepraam, fixes [#908])
- Improve DNS errors and add EDEs. In particular do not return NXDOMAIN for
  SOA queries when no zone data is available. ([#934] by @Philip-NLnetLabs)
- Don't store references to non-existing loaded IXFR diffs. ([#936] by @ximon18)
- During incremental signing, allow re-signing a zone whose SOA record is
  unchanged. ([#940] by @Philip-NLnetLabs)
- Don't abort XFR transfers if the response buffer is full. ([#941] by
  @ximon18)
- If a zone is reloaded, and is read from a zonefile or via AXFR, check whether
  the zone has changed and cancel the load operation if it has not. ([#945] by
  @bal-e, fixes [#937])
- Wrong serial requested from upstream via IXFR due to compaction bug.
  ([#952] by @ximon18, fixes [#948])
- Correctly restore SOAs for standalone diffs. ([#955] by @bal-e,
  fixes [#953])
- 'a patchset could not be applied' error during zone restoration.
  ([#959] by @ximon18, fixes [#956])
- Include DNSSEC records in the loaded zone when compacting.
  ([#961] by @ximon18, fixes [#960])

### Other changes

- Improve memory use for unsigned data in incremental signing. ([#866] by
  @Philip-NLnetLabs)
- Enhance signing tests. ([#848], [#946] by @Philip-NLnetLabs)
- Specify key roll strategies explicitly rather than using `dnst keyset`
  defaults. ([#933] by @ximon18)
- Add some DEBUG and TRACE logging about IXFR outbound request activity.
  ([#947] by @ximon18)

### Documentation improvements

- RST markup fixes to systemd socket activation quick start notes. ([#858] by
  @ximon18)
- Document key roll strategies used by Cascade. ([#933] by @ximon18)

### Known issues

- Removing a zone while an operation is ongoing (e.g. loading or signing) may
  cause Cascade to crash. In the next release, we will only allow zones in
  maintenance mode to be removed.

### Acknowledgements

Thanks to @bortzmeyer and @gryphius for testing Cascade and providing valuable
feedback!

[#908]: https://github.com/NLnetLabs/cascade/issues/908
[#937]: https://github.com/NLnetLabs/cascade/issues/937
[#948]: https://github.com/NLnetLabs/cascade/issues/948
[#953]: https://github.com/NLnetLabs/cascade/issues/953
[#956]: https://github.com/NLnetLabs/cascade/issues/956
[#960]: https://github.com/NLnetLabs/cascade/issues/960

[#657]: https://github.com/NLnetLabs/cascade/pull/657
[#848]: https://github.com/NLnetLabs/cascade/pull/848
[#858]: https://github.com/NLnetLabs/cascade/pull/858
[#866]: https://github.com/NLnetLabs/cascade/pull/866
[#900]: https://github.com/NLnetLabs/cascade/pull/900
[#901]: https://github.com/NLnetLabs/cascade/pull/901
[#907]: https://github.com/NLnetLabs/cascade/pull/907
[#913]: https://github.com/NLnetLabs/cascade/pull/913
[#933]: https://github.com/NLnetLabs/cascade/pull/933
[#933]: https://github.com/NLnetLabs/cascade/pull/933
[#934]: https://github.com/NLnetLabs/cascade/pull/934
[#936]: https://github.com/NLnetLabs/cascade/pull/936
[#940]: https://github.com/NLnetLabs/cascade/pull/940
[#941]: https://github.com/NLnetLabs/cascade/pull/941
[#942]: https://github.com/NLnetLabs/cascade/pull/942
[#945]: https://github.com/NLnetLabs/cascade/pull/945
[#946]: https://github.com/NLnetLabs/cascade/pull/946
[#947]: https://github.com/NLnetLabs/cascade/pull/947
[#952]: https://github.com/NLnetLabs/cascade/pull/952
[#955]: https://github.com/NLnetLabs/cascade/pull/955
[#959]: https://github.com/NLnetLabs/cascade/pull/959
[#961]: https://github.com/NLnetLabs/cascade/pull/961

## 0.1.0-beta5 'Got that holiday feeling'

Released 2026-07-10.

### Breaking changes

- Persist zone fixes and improvements. ([#804] by @ximon18)

### Bug fixes

- Overhaul how re-signing timers are managed, preventing race conditions causing
  crashes when zones are removed. ([#863] by @bal-e, reported in [#730] by
  @jpmens)
- Prohibit removing a zone while it is being restored from disk.
  ([#886] by @bal-e)

### Other changes

- Speedup zone restore by parallelizing sorting. ([#872] by @ximon18)
- Make logging during zone restoration consistent. ([#874] by @ximon18)
- Improve memory use of NSEC(3) in incremental signing. ([#842] by
  @Philip-NLnetLabs)
- Log the reason when unable to restore zone state on startup. ([#878] by
  @ximon18)
- Add metrics for the duration of the last loading and signing operations.
  ([#876] by @tertsdiepraam)

### Known issues

- Removing a zone whilst it is being signed causes a panic. ([#888])
- Removing a zone does not cleanup its persisted state files. ([#889])

### Acknowledgements

Thanks to @bortzmeyer, @bzwitt, @gryphius and @jpmens for testing Cascade and
providing valuable feedback!

[#730]: https://github.com/NLnetLabs/cascade/issues/730
[#804]: https://github.com/NLnetLabs/cascade/pull/804
[#842]: https://github.com/NLnetLabs/cascade/pull/842
[#863]: https://github.com/NLnetLabs/cascade/pull/863
[#872]: https://github.com/NLnetLabs/cascade/pull/872
[#874]: https://github.com/NLnetLabs/cascade/pull/874
[#876]: https://github.com/NLnetLabs/cascade/pull/876
[#878]: https://github.com/NLnetLabs/cascade/pull/878
[#888]: https://github.com/NLnetLabs/cascade/pull/888
[#889]: https://github.com/NLnetLabs/cascade/pull/889

## 0.1.0-beta4 'Irish Goodbye'

Released 2026-07-03.

### Breaking changes

- Remove systemd socket binding to port 53 in supplied packages ([#847] by
  @ximon18).

- Add prometheus metrics for zone transfers and loaded zone bytes and records.
  ([#538] by @mozzieongit and @tertsdiepraam)

### Bug fixes

- If the input zone contains DNSSEC records, they are removed during signing,
  but (changes to them) were still showing up in IXFR output from the signed
  zone; remove them from IXFRs ([#835] by @bal-e, reported in [#798] by
  @gryphius).

- Overhaul how signing operations are enqueued for concurrency control,
  preventing aborted signing operations from accumulating memory ([#789] by
  @bal-e, reported in [#675] by @Philip-NLnetLabs)

### Other changes

- Extend cascade tsig remove error to report the users of the key. ([#719] by
  @ximon18)
- Reduce the memory use of RRSIGs during incremental signing. ([#824] by
  @Philip-NLnetLabs)

### Documentation improvements

- Update note about compatibility with NetHSM. ([#621] by @jans23)
- Document the `cascade info` command ([#838] by @ximon18)
- Add a `CONTRIBUTING.md` ([#850] by @tertsdiepraam)

### Known issues

- Cascade can crash due to a race condition when removing a zone. ([#730],
  reported by @jpmens)

### Acknowledgements

Thanks to @jpmens, @gryphius, and @jans23 for testing Cascade and providing
valuable feedback and contributions!

[#621]: https://github.com/NLnetLabs/cascade/pull/621
[#719]: https://github.com/NLnetLabs/cascade/pull/719
[#824]: https://github.com/NLnetLabs/cascade/pull/824
[#835]: https://github.com/NLnetLabs/cascade/pull/835
[#838]: https://github.com/NLnetLabs/cascade/pull/838
[#789]: https://github.com/NLnetLabs/cascade/pull/789
[#841]: https://github.com/NLnetLabs/cascade/pull/841
[#847]: https://github.com/NLnetLabs/cascade/pull/847
[#850]: https://github.com/NLnetLabs/cascade/pull/850

[#730]: https://github.com/NLnetLabs/cascade/issues/730
[#798]: https://github.com/NLnetLabs/cascade/issues/798
[#675]: https://github.com/NLnetLabs/cascade/issues/675

## 0.1.0-beta3 'Villa Volta'

Released 2026-06-19.

Feedback welcome at https://community.nlnetlabs.nl/, bug reports can be
raised at https://github.com/NLnetLabs/cascade/issues.

### Breaking changes

- Return some proper JSON for the health API endpoint. ([#810] by
  @tertsdiepraam)

### New

- Add all policy info to the policy show command. ([#738] by @tertsdiepraam)
- Print a message in list commands when no items can be shown. ([#807] by
  @tertsdiepraam)
- Add `CASCADE_DAEMON` env var for the CLI. ([#817] by @tertsdiepraam)
- Support importing keys by private key path as well as public key path.
  ([#820] by @ximon18)
- Add basic info command to get daemon version. ([#815] by @tertsdiepraam)

### Bug fixes

- Prevent a crash when re-signing fails. ([#821] by @bal-e)

### Documentation improvements

- Add the word client to `--version`. ([#814] by @tertsdiepraam)
- Document incremental signing. ([#639] by @bal-e)
- More incremental signing docs. ([#829] by @bal-e)

### Known issues

- Restoring with a rejected signed zone in the history causes loss of the
  published zone. ([#825])

### Acknowledgements

Thanks to @davidgroves, @jpmens, @gryphius, and @marcgweg for testing Cascade
and providing valuable feedback!

[#639]: https://github.com/NLnetLabs/cascade/pull/639
[#738]: https://github.com/NLnetLabs/cascade/pull/738
[#807]: https://github.com/NLnetLabs/cascade/pull/807
[#810]: https://github.com/NLnetLabs/cascade/pull/810
[#814]: https://github.com/NLnetLabs/cascade/pull/814
[#815]: https://github.com/NLnetLabs/cascade/pull/815
[#817]: https://github.com/NLnetLabs/cascade/pull/817
[#820]: https://github.com/NLnetLabs/cascade/pull/820
[#821]: https://github.com/NLnetLabs/cascade/pull/821
[#825]: https://github.com/NLnetLabs/cascade/pull/825
[#829]: https://github.com/NLnetLabs/cascade/pull/829

## 0.1.0-beta2 'Donde comen dos, comen tres'

Released 2026-06-12.

This is a breaking release, it is NOT backward compatible with 0.1.0-beta1.
State files generated by earlier versions must be removed before starting the
beta2 daemon. Policy files will also need updating.

Feedback welcome at https://community.nlnetlabs.nl/, bug reports can be
raised at https://github.com/NLnetLabs/cascade/issues.

### Breaking changes

- Rename policy field `server.outbound.accept-xfr-from` to
  `server.outbound.provide-xfr-to`. ([#722] by @ximon18).

### New

- Add an extra decimal digit to formatted numbers like "4KB" in
  `cascade zone status` output. ([#794] by @tertsdiepraam)

### Bug fixes

- Ignore re-signing without a published signed instance. ([#795] by @bal-e)
- Account for TTL-only changes in incremental re-signing. ([#803] by
  @Philip-NLnetLabs)
- Actually use changes on policy reload. ([#606] by @bal-e)

### Documentation improvements

- Fixes and improvements to the "Zone Transfers" page. ([#704] by @jpmens)
- required=true no longer seems to exist, hence remove its mention from
  comment. ([#708] by @jpmens)
- Corrections to the "Key Management" documentation page. ([#711] by @jpmens)
- Note in CLI help that the source to zone add can include a TSIG key name.
  ([#714] by @ximon18)
- Fix position of colon ':' character in tsig add subcommand docs. ([#716] by
  @ximon18)
- Add inline table example to policy template. ([#720] by @jpmens)

### Acknowledgements

Thanks to @jpmens and @gryphius for testing Cascade and providing valuable
feedback and contributions to the documentation.

[#606]: https://github.com/NLnetLabs/cascade/pull/606
[#704]: https://github.com/NLnetLabs/cascade/pull/704
[#708]: https://github.com/NLnetLabs/cascade/pull/708
[#711]: https://github.com/NLnetLabs/cascade/pull/711
[#714]: https://github.com/NLnetLabs/cascade/pull/714
[#716]: https://github.com/NLnetLabs/cascade/pull/716
[#720]: https://github.com/NLnetLabs/cascade/pull/720
[#722]: https://github.com/NLnetLabs/cascade/pull/722
[#794]: https://github.com/NLnetLabs/cascade/pull/794
[#795]: https://github.com/NLnetLabs/cascade/pull/795
[#803]: https://github.com/NLnetLabs/cascade/pull/803

## 0.1.0-beta1 'Slàinte mhath'

Released 2026-06-05.

This is a breaking release, it is NOT backward compatible with 0.1.0-alpha5.
State files generated by earlier versions must be removed before starting the
beta1 daemon. Configuration files that use settings that are removed in this
release will also need updating.

Since alpha5 there have been major internal architectural changes, rewrites to
most of the code and changes in the format of the Cascade runtime state files.
The architecture from an end user perspective is however mostly unchanged,
with the exception of the output of `cascade zone status` and that the review
hook functionality has been improved and extended.

These changes were made to ensure that Cascade zone pipelines are always
in a single deterministic state, achieved by switching from an event
producer-consumer model to a state machine based model, which resolves the
inconsistent state issues observed with the alpha series of releases. Storage
of zone record data has also been restructured to decrease memory usage.
Note that incremental signing has not yet been tuned and thus improvements in
memory consuption are expected in future releases.

Read on for a (non-exhaustive) summary of what has changed.

Feedback welcome at https://community.nlnetlabs.nl/, bug reports can be
raised at https://github.com/NLnetLabs/cascade/issues.

### Breaking changes

- Alpha series state files are not readable by this release. State files will
  therefore need to be deleted before running Cascade.
- Cascade now requires `dnst` version 0.2.0 or higher, the cascade specific
  `cascade-dnst` used by the alpha series lacks functionality required by
  this beta release. Users must upgrade to the latest `dnst` release and
  ensure that the `dnst-binary-path` config file setting points to the updated
  `dnst` binary.

### New

- Add initial prometheus metrics ([#405] by @mozzieongit)
- Incremental signing. ([#536] by @Philip-NLnetLabs)
- Persist and restore zones. ([#550] by @ximon18)
- Upstream and `dnst keyset` TSIG support. ([#564] by @ximon18)
- TSIG downstream support and XFR in access control. ([#587] by @ximon18)
- Add IXFR out support. ([#605] by @ximon18)
- Add maintenance mode. ([#610] by @tertsdiepraam)
- Soft halt. ([#616] by @tertsdiepraam)
- Add `signature-refresh-interval` and `key-roll-time`. ([#623] by
  @Philip-NLnetLabs)
- Add `auto-remove-delay` policy option. ([#634] by @Philip-NLnetLabs)
- Send current SOA as `unsecure hint` in the ANSWER section with a NOTIFY.
  ([#670] by @ximon18)

### Bug fixes

- Also promote zone to signable when review is approved. ([#398] by @ximon18)
- Support using BIND as a secondary nameserver. ([#444] by @ximon18)
- Trigger global state save on `zone add`. ([#496] by @mozzieongit)
- Also include CDS and CDNSKEY RRsets. ([#566] by @Philip-NLnetLabs)
- Switch to `exit_signalled` from `daemonbase` to also handle SIGTERM. ([#597]
  by @Philip-NLnetLabs)
- Ignore NOTIFY if the zone was sourced from a file. ([#644] by @ximon18)

### Other changes

- Added integration test framework ([#370] by @mozzieongit).
  - Added tests using the new integration test framework.
- An entirely rewritten zone loader. ([#402] by @tertsdiepram and @bal-e)
- Add prometheus metrics. ([#405] by @mozzieongit)
- Trigger global state save on zone add. ([#461] by @tertsdiepram)
- Remove hello world HTTP / response. ([#559] by @ximon18)
- Require at least version 0.2.0 of `dnst`. (by @Philip-NLnetLabs)
- Config: Remove `notify-listeners` config option and renumber the default
  port numbers to close the resulting gap. ([#518] by @tertsdiepraam)
- Logging: Enable axum tracing. ([#475] by @ximon18)
- Logging: Log HTTP server listen addresses and mention remote control and
  metrics. ([#489] by @mozzieongit)
- CLI: Add git commit hash to version string. ([#468] by @mozzieongit)
- CLI: Mark options at the root as global so they can be specified after
  subcommands. ([#368] by @tertsdiepram)
- CLI: Prefix `cascaded --help` output with a one line description of the
  application. ([#409] by @ximon18)
- CLI: Reduce client timeout to 30 seconds. ([#491] by @mozzieongit)
- CLI: Use 'tracing_subscriber' for logging. (by @bal-e)
- CLI: Improve CLI error messages on HTTP/TCP errors. (by @mozzieongit)
- CLI: Report back what changes were made to logging and require at least one
  option set. ([#503] by @mozzieongit)
- CLI: Improve zone added CLI response based on user feedback. ([#521] by
  @ximon18)
- CLI: Improve CLI HTTP error messages. ([#490] by @mozzieongit)
- CLI: Add a CLI command to get the DS/DNSKEY/CDS RRset for a zone. ([#539] by
  @mozzieongit)
- CLI: Status rework. ([#567] by @tertsdiepraam)
- CLI: Add last error to zone status. ([#600] by @tertsdiepraam)
- CLI: Report progress of zonefile loading. ([#602] by @tertsdiepraam)
- CLI: Show TSIG key of source in output of CLI command `zone status`. ([#615]
  by @ximon18)
- CLI: Improve `zone history` for incremental signing. ([#660] by
  @Philip-NLnetLabs)
- Domain: Fix KeyPair for ED448. ([#domain-608] by @Philip-NLnetLabs)
- Domain: Implement support for the RP record type. ([#domain-620] by @mozzieongit)

### Documentation improvements

- Add `--bin dnst` to keyset build from source docs. (by @mozzieongit)
- "Integrating with a SmartCard-HSM" page. ([#191], [#246] and [#361] by
  @jpmens)
- "Integrating with a Nitrokey NetHSM" page. ([#365] by @jpmens)
- Use a more appropriate `log-target` example file path. ([#411] by @ximon18)
- Document stdout/err redirect to /dev/null on daemonize. (by @mozzieongit)
- Update docs. ([#691] by @Philip-NLnetLabs)
- Maintenance mode docs. ([#695] by @tertsdiepraam)

### Building / Packaging

- Removed dependencies on 'async-trait', 'jiff' and 'syslog'. (by @bal-e)
- README.md was installed by the RPM package but not by the DEB package.
  ([#428] by @ximon18)
- Add `http1` feature to axum to fix `cargo install` build. ([#473] by
  @tertsdiepraam)
- Implement panic hook to log panic message and backtrace to configured log
  target. (by @mozzieongit)

### Policy changes

- New `key-manager.auto-remove-delay`.
- New `key-manager.publication-nameservers`.
- New `key-manager.signature-refresh-interval`.
- New `key-manager.key-roll-time`.
- `loader.review.required` replaced by `loader.review.mode`.
- `loader.review.cmd-hook` renamed to `loader.review.hook`.
- New `loader.review.on-reject`.
- `signer.review.required` replaced by `signer.review.mode`.
- `signer.review.cmd-hook` renamed to `signer.review.hook`.
- New `signer.review.on-reject`.
- New `server.outbound.accept-xfr-from`.

### CLI changes

- New `keyset get` subcommand.
- New `tsig` subcommand.
- New `zone override` subcommand.
- New `zone reset` subcommand.
- New `zone maintenance` subcommand.

### Acknowledgements

Our continued thanks to @jpmens, @bortzmeyer, @gryphius and also to @alarig,
@ldc77shirt, @leoliang1987, @puzzle-it-nu and @Tachi107 for trying out Cascade.

[#191]: https://github.com/NLnetLabs/cascade/pull/191
[#246]: https://github.com/NLnetLabs/cascade/pull/246
[#361]: https://github.com/NLnetLabs/cascade/pull/361
[#365]: https://github.com/NLnetLabs/cascade/pull/365
[#368]: https://github.com/NLnetLabs/cascade/pull/368
[#370]: https://github.com/NLnetLabs/cascade/pull/370
[#398]: https://github.com/NLnetLabs/cascade/pull/398
[#402]: https://github.com/NLnetLabs/cascade/pull/402
[#405]: https://github.com/NLnetLabs/cascade/pull/405
[#409]: https://github.com/NLnetLabs/cascade/pull/409
[#411]: https://github.com/NLnetLabs/cascade/pull/411
[#428]: https://github.com/NLnetLabs/cascade/pull/428
[#444]: https://github.com/NLnetLabs/cascade/pull/444
[#461]: https://github.com/NLnetLabs/cascade/pull/461
[#468]: https://github.com/NLnetLabs/cascade/pull/468
[#473]: https://github.com/NLnetLabs/cascade/pull/473
[#475]: https://github.com/NLnetLabs/cascade/pull/475
[#489]: https://github.com/NLnetLabs/cascade/pull/489
[#490]: https://github.com/NLnetLabs/cascade/pull/490
[#491]: https://github.com/NLnetLabs/cascade/pull/491
[#496]: https://github.com/NLnetLabs/cascade/pull/496
[#503]: https://github.com/NLnetLabs/cascade/pull/503
[#518]: https://github.com/NLnetLabs/cascade/pull/518
[#521]: https://github.com/NLnetLabs/cascade/pull/521
[#536]: https://github.com/NLnetLabs/cascade/pull/536
[#538]: https://github.com/NLnetLabs/cascade/pull/538
[#539]: https://github.com/NLnetLabs/cascade/pull/539
[#550]: https://github.com/NLnetLabs/cascade/pull/550
[#555]: https://github.com/NLnetLabs/cascade/pull/555
[#559]: https://github.com/NLnetLabs/cascade/pull/559
[#564]: https://github.com/NLnetLabs/cascade/pull/564
[#566]: https://github.com/NLnetLabs/cascade/pull/566
[#567]: https://github.com/NLnetLabs/cascade/pull/567
[#587]: https://github.com/NLnetLabs/cascade/pull/587
[#597]: https://github.com/NLnetLabs/cascade/pull/597
[#600]: https://github.com/NLnetLabs/cascade/pull/600
[#602]: https://github.com/NLnetLabs/cascade/pull/602
[#605]: https://github.com/NLnetLabs/cascade/pull/605
[#610]: https://github.com/NLnetLabs/cascade/pull/610
[#615]: https://github.com/NLnetLabs/cascade/pull/615
[#616]: https://github.com/NLnetLabs/cascade/pull/616
[#623]: https://github.com/NLnetLabs/cascade/pull/623
[#634]: https://github.com/NLnetLabs/cascade/pull/634
[#644]: https://github.com/NLnetLabs/cascade/pull/644
[#660]: https://github.com/NLnetLabs/cascade/pull/660
[#670]: https://github.com/NLnetLabs/cascade/pull/670
[#691]: https://github.com/NLnetLabs/cascade/pull/691
[#695]: https://github.com/NLnetLabs/cascade/pull/695

[#domain-608]: https://github.com/NLnetLabs/domain/pull/608
[#domain-620]: https://github.com/NLnetLabs/domain/pull/620

## 0.1.0-alpha5 'Colline de la Croix'

Released 2025-11-21.

### Breaking changes

- `cascade config reload` has been removed.  Configuration can only be reloaded
  by restarting Cascade.  The command was never fully supported, since changes
  to many configuration settings would be ignored.  ([#330] by @bal-e)

### New

- `cascade debug change-logging` can be used to change how Cascade logs
  information at runtime, which is a useful debugging aid.  This functionality
  was previously provided by `cascade config reload`.  ([#330] by @bal-e)

- `cascade status keys` now prints information about DNSSEC keys and rollovers,
  across all known zones.  It will prioritize keys with the soonest rollover
  actions. ([#288] by @tertsdiepraam)

### Bug fixes

- Changes to the `[key-manager]` section in zone policy will now propagate those
  changes into existing zones for that policy.  ([#355] by @Philip-NLnetLabs)

- The threads spawned by Cascade are now named `cascade-worker` instead of
  generic names like `tokio-worker`.  ([#356] by @tertsdiepraam)

### Documentation improvements

- Note incompatibility with NitroKey v2.0.0 PKCS#11 module ([#357] by @ximon18)

- Note file access limitations for review scripts ([#358] by @tertsdiepraam)

### Acknowledgements

Our continued thanks to @jpmens, @bortzmeyer, and @gryphius for trying out
Cascade.

[#330]: https://github.com/NLnetLabs/cascade/pull/330
[#355]: https://github.com/NLnetLabs/cascade/pull/355
[#356]: https://github.com/NLnetLabs/cascade/pull/356
[#357]: https://github.com/NLnetLabs/cascade/pull/357
[#358]: https://github.com/NLnetLabs/cascade/pull/358

## 0.1.0-alpha4 'Mont-Royal'

Released 2025-11-07.

### New

- The stdout/stderr of review scripts is now logged ([#281] by @tertsdiepraam)
- Cascade now logs its version number on startup ([#286] by @tertsdiepraam)
- Cascade outputs more colorful logs ([#287] by @tertsdiepraam)

### Bug fixes

- Zone parsing errors now cause a soft-halt instead of a hard-halt ([#280] by @tertsdiepraam)
- Signing statistics now present accurate values related to NSEC(3) ([#271] by @bal-e)

### Other changes

- Use `tracing-subscriber` for logging ([#287] by @tertsdiepraam)

### Documentation improvements

- Document Cascade's dependency on OpenSSL ([#277] by @AlexanderBand)

### Acknowledgements

Our continued thanks to @jpmens, @bortzmeyer, and @gryphius for trying out
Cascade.

[#271]: https://github.com/NLnetLabs/cascade/pull/271
[#277]: https://github.com/NLnetLabs/cascade/pull/277
[#280]: https://github.com/NLnetLabs/cascade/pull/280
[#281]: https://github.com/NLnetLabs/cascade/pull/281
[#286]: https://github.com/NLnetLabs/cascade/pull/286
[#287]: https://github.com/NLnetLabs/cascade/pull/287


## 0.1.0-alpha3 'Rue des Cascades'

Released 2025-10-24.

### Breaking changes

- Cascade now loads configuration files when it (re)starts, instead of waiting
  for an explicit `cascade config reload` command. ([#258] by @bal-e)

### Bug fixes

- The Cascade CLI only produces color output on terminals, while respecting
  relevant environment variables. Previously it would unconditionally output
  color, even when called from a script or in a pipeline. ([#256] by
  @tertsdiepraam)

- Errors from `cascade keyset` will no longer halt the pipeline ([#265] by
  @tertsdiepraam)

- Resolve systemd startup failure ([#233] by @ximon18)

### Documentation improvements

- General refinement ([#239], [#240], [#241], [#257], [#263], [#264] by
  @AlexanderBand)
- Expand HSM documentation ([#236], [#246], [#259] by @jpmens)
- Add man page for `kmip2pkcs11` ([#260] by @mozzieongit)

### Acknowledgements

Many thanks go to @jpmens and @bortzmeyer for trying out the alpha release of
Cascade and extensively reporting the issues they found, even contributing
documentation.

[#233]: https://github.com/NLnetLabs/cascade/pull/233
[#236]: https://github.com/NLnetLabs/cascade/pull/236
[#239]: https://github.com/NLnetLabs/cascade/pull/239
[#240]: https://github.com/NLnetLabs/cascade/pull/240
[#241]: https://github.com/NLnetLabs/cascade/pull/241
[#246]: https://github.com/NLnetLabs/cascade/pull/246
[#256]: https://github.com/NLnetLabs/cascade/pull/256
[#257]: https://github.com/NLnetLabs/cascade/pull/257
[#258]: https://github.com/NLnetLabs/cascade/pull/258
[#259]: https://github.com/NLnetLabs/cascade/pull/259
[#260]: https://github.com/NLnetLabs/cascade/pull/260
[#263]: https://github.com/NLnetLabs/cascade/pull/263
[#264]: https://github.com/NLnetLabs/cascade/pull/264
[#265]: https://github.com/NLnetLabs/cascade/pull/265


## 0.1.0-alpha2 'Cascader la vertu'

Released 2025-10-17.

### New

- Added a `cascade health` CLI subcommand by @ximon18 ([#208])
- Added a `cascade status` CLI subcommand by @ximon18 ([#211])
- Add CASCADE_SERVER_IP and CASCADE_SERVER_PORT environment variables for
  review hooks by @mozzieongit ([#213])

### Bug fixes

- Resume the pipeline when a new zone is loaded by @bal-e and @ximon18 ([#153])
- Fix confusing error message when `dnst` is missing by @mozzieongit ([#158])
- Fix panic when started via systemd due to "No such device or address" by
  @mozzieongit ([#163])
- Set default CLASS for loaded zone files to IN by @mozzieongit ([#164])
- Fix home directory for useradd cascade in packages by @mozzieongit ([#171])
- Crashes when server not specified by @mozzieongit ([#172])
- "The TTL of the RRSIG exceeds the value of its Original TTL field" by
  @ximon18 ([#174])
- Fix error on startup "Could not load the state file: invalid type: map,
  expected a string" by @mozzieongit ([#184], [#189])
- Ensure `dnst keyset` warnings are logged and included in zone history
  by @ximon18 ([#207])
- Fix "Cannot acquire the queue semaphore" causing signing to be cancelled
  by @ximon18 ([#209])

### Other changes

- Introduce stdout/stderr log targets to replace using File to log to stdout by
  @mozzieongit ([#176])
- Check for compatible `dnst` on startup by @mozzieongit ([#180])
- Use MultiThreadedSorter for faster sorting before signing by @ximon18
  ([#219])
- Pre-create /etc/cascade/policies when installing via DEB/RPM package ([#233])
- Set homepage and documentation properties in Cargo.toml by @maertsen
  (98d988d0)

### Documentation improvements

- Add documentation about integrating with a SmartCard-HSM by @jpmens ([#191])
- Make it clear that state is human-readable but not writable by @mozzieongit
  and @maertsen ([#188])
- Explicitly mention the need for config reload in the config file format man
  page by @mozzieongit ([#181])
- Use proposed/testing names where appropriate by @ximon18 ([#170])
- Fix the "unit-time" policy setting documentation by @jpmens ([#167])
- Remove non-existing variable in example review script comment by @jpmens
  ([#196])
- Add an intro to DNSSEC and a Glossary by @alexanderband ([#206]) 
- Don't fail to show signing statistics for a finished signing operation when
  a signing operation was subsequently aborted by @ximon18 ([#210])
- Improve documentation about review hooks by @mozzieongit ([#216])
- Simplify review script example mention need for faster sorting before
  signing by @mozzieongit ([#218])
- Add key management documentation by @Philip-NLnetLabs ([#225])
- Add approve/reject to cascade-zone man page by @ximon18 ([#227])
- Note steps required to upgare an alpha version of Cascade by @ximon18 ([#230])
- Document that some policy options also require a restart by @mozzieongit
  (6cdc126)
- Remove a broken link by @ximon18 (bbae66af)

### Acknowledgements

Many thanks go to @jpmens and @bortzmeyer for trying out the alpha release of
Cascade and extensively reporting the issues they found.

[#153]: https://github.com/NLnetLabs/cascade/pull/153
[#158]: https://github.com/NLnetLabs/cascade/pull/158
[#163]: https://github.com/NLnetLabs/cascade/pull/163
[#164]: https://github.com/NLnetLabs/cascade/pull/164
[#167]: https://github.com/NLnetLabs/cascade/pull/167
[#170]: https://github.com/NLnetLabs/cascade/pull/170
[#171]: https://github.com/NLnetLabs/cascade/pull/171
[#172]: https://github.com/NLnetLabs/cascade/pull/172
[#174]: https://github.com/NLnetLabs/cascade/pull/174
[#176]: https://github.com/NLnetLabs/cascade/pull/176
[#180]: https://github.com/NLnetLabs/cascade/pull/180
[#181]: https://github.com/NLnetLabs/cascade/pull/181
[#184]: https://github.com/NLnetLabs/cascade/pull/184
[#188]: https://github.com/NLnetLabs/cascade/pull/188
[#189]: https://github.com/NLnetLabs/cascade/pull/189
[#191]: https://github.com/NLnetLabs/cascade/pull/191
[#196]: https://github.com/NLnetLabs/cascade/pull/196
[#206]: https://github.com/NLnetLabs/cascade/pull/206
[#207]: https://github.com/NLnetLabs/cascade/pull/207
[#208]: https://github.com/NLnetLabs/cascade/pull/208
[#209]: https://github.com/NLnetLabs/cascade/pull/209
[#210]: https://github.com/NLnetLabs/cascade/pull/210
[#211]: https://github.com/NLnetLabs/cascade/pull/211
[#213]: https://github.com/NLnetLabs/cascade/pull/213
[#216]: https://github.com/NLnetLabs/cascade/pull/216
[#217]: https://github.com/NLnetLabs/cascade/pull/217
[#218]: https://github.com/NLnetLabs/cascade/pull/218
[#219]: https://github.com/NLnetLabs/cascade/pull/219
[#225]: https://github.com/NLnetLabs/cascade/pull/225
[#227]: https://github.com/NLnetLabs/cascade/pull/227
[#230]: https://github.com/NLnetLabs/cascade/pull/230
[#233]: https://github.com/NLnetLabs/cascade/pull/233


## 0.1.0-alpha 'Globen'

Released 2025-10-07

Initial release
