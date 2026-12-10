cascade zone
============

Synopsis
--------

:program:`cascade` ``[GLOBAL OPTIONS]`` :term:`zone` ``<COMMAND>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`add` ``[OPTIONS]`` ``--source <SOURCE>`` ``--policy <POLICY>`` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`edit` ``[OPTIONS]`` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`remove` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`list`

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`reload` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`approve` ``<--unsigned|--signed>``  ``<NAME>`` ``<SERIAL>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`reject` ``<--unsigned|--signed>``  ``<NAME>`` ``<SERIAL>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`override` ``<--unsigned|--signed>`` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`status` ``[--detailed]`` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`reset` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`history` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`maintenance` ``<enable|disable>`` ``<NAME>``

:program:`cascade` ``[GLOBAL OPTIONS]`` zone :subcmd:`set-last-signed-serial` ``<NAME>`` ``<SERIAL>``

Description
-----------

Manage Cascade's zones.

Global Options
--------------

See :doc:`cascade` for information about global options supported by every CLI
command.

Commands
--------

.. subcmd:: add

   Add a new zone.

.. subcmd:: edit

   Change settings for an existing zone.

   Maintenance mode must be enabled (see :subcmd:`zone maintenance`). In
   addition, the zone must be passive (with no ongoing operations) or in a
   hard-halt state.

.. subcmd:: remove

   Remove a zone.

   Maintenance mode must be enabled (see :subcmd:`zone maintenance`). In
   addition, the zone must be passive (with no ongoing operations) or in a
   hard-halt state.

   Key management files (state, config and on-disk key files) will be moved
   to the attic directory. See the description of the ``attic-dir`` entry
   in :doc:`cascaded-config.toml`.

   .. note:: Once removed, downstream servers will no longer be able to fetch
             the zone!

.. subcmd:: list

   List registered zones.

.. subcmd:: reload

   Reload a zone.

.. subcmd:: approve

   Approve a zone being reviewed.

.. subcmd:: reject

   Reject a zone being reviewed.

.. subcmd:: override

   Override a previous rejection of a zone review.

.. subcmd:: status

   Get the status of a single zone.

   Also reports any issues that occured with recent operations on the zone
   and whether the zone is being restored from disk.

.. subcmd:: reset

   Reset the pipeline for a zone to get it out of a halted state.

.. subcmd:: history

   Get the history of a single zone.

.. subcmd:: maintenance

   Enable or disable maintenance mode for the zone.

   In maintenance mode, Cascade will not act on the zone autonomously (e.g. to
   load new zone data or refresh signatures). This quiet state is helpful for
   debugging and changing zone configuration.

   .. note:: If maintenance mode is enabled while a new instance of the zone
             is being built (i.e. loading, signing, review, etc. is ongoing),
             it will not be canceled; maintenance mode will go into effect once
             the operation completes.

.. subcmd:: set-last-signed-serial

   Set the zone state variable that keeps track of the last :term:`serial number` used
   for the :term:`signed zone`.

   In case of counter policy,
   this causes the serial number of the next signed zone to be
   the "last-signed-serial" plus one. For date-counter,
   if "last-signed-serial" is the current day, then the serial number of
   the next signed zone will be one higher.

   It also affects whether the next serial is considered larger than
   the previous serial. This can make a difference when switching
   serial policies or (in the case of the keep policy) when the
   serial number of the :term:`unsigned zone` went backwards.

Options for :subcmd:`zone add`
------------------------------

.. option:: --source <IP>[:<PORT>][^<TSIG_KEY_NAME>]|<ZONEFILE_PATH>

   The zone source can be the IP address of an upstream nameserver (with
   or without port, defaults to port 53) or the path to a :term:`zone file` locally
   available to the ``cascaded`` daemon.

   When specifying an upstream nameserver you may also optionally specify
   the name of an :RFC:`8945` :term:`TSIG` key that should be used to authenticate
   communication with the upstream.

   Zones sourced from an upstream nameserver will be automatically updated
   if a new version is detected via a :term:`SOA` query, either based on the zone's
   SOA record timers, or in response to an :RFC:`1996` :term:`NOTIFY` message from
   the upstream.

   Zones can also be manualy updated via :program:`cascade` :subcmd:`reload`.

   For zones that have already been retrieved at least once via :term:`AXFR`, subsequent
   refreshes will attempt to use :term:`IXFR` and fallback to AXFR if IXFR is not
   available.

   .. note:: When running :program:`cascade` :subcmd:`zone add` from a
             different host than where the Cascade daemon is running, make
             sure that the source (whether filesystem path or IP address) is
             reachable by the Cascade daemon.

   .. note:: If using a TSIG key the key must first be added to Cascade via
             :program:`cascade` :subcmd:`tsig add`.

.. option:: --policy <POLICY>

   Policy to use for this zone.

   Note: At present to use a :term:`HSM <Hardware security module (HSM)>` with a zone
   the HSM must exist and be configured in the policy used by the zone when the zone is
   added. It is not possible to change it later in this alpha version of Cascade.

.. option:: --import-public-key <IMPORT_PUBLIC_KEY>

   Import a public key to be included in the :term:`DNSKEY` :term:`RRset <Resource
   Record Set (RRset)>`.

   This needs to be a file path accessible by the Cascade daemon.

.. option:: --import-ksk-file <IMPORT_KSK_FILE>

   Import a key pair as a :term:`KSK <Key signing key (KSK)>`.

   The file path needs to either be a public key file of the KSK with
   extension .key, or a private key file of the KSK with extension .private.
   The path to the other half of the key will be derived by replacing .key
   with .private or vice versa. Key files are not actually copied from the
   specified paths and must remain accessible to the server.

.. option:: --import-zsk-file <IMPORT_ZSK_FILE>

   Import a key pair as a :term:`ZSK <Zone signing key (ZSK)>`.

   The file path needs to either be a public key file of the ZSK with
   extension .key, or a private key file of the ZSK with extension .private.
   The path to the other half of the key will be derived by replacing .key
   with .private or vice versa. Key files are not actually copied from the
   specified paths and must remain accessible to the server.

.. option:: --import-csk-file <IMPORT_CSK_FILE>

   Import a key pair as a :term:`CSK <Combined signing key (CSK)>`.

   The file path needs to either be a public key file of the CSK with
   extension .key, or a private key file of the CSK with extension .private.
   The path to the other half of the key will be derived by replacing .key
   with .private or vice versa. Key files are not actually copied from the
   specified paths and must remain accessible to the server.

.. option:: --import-ksk-kmip <server> <public_id> <private_id> <algorithm> <flags>

   Import a KSK from an HSM.

.. option:: --import-zsk-kmip <server> <public_id> <private_id> <algorithm> <flags>

   Import a ZSK from an HSM.

.. option:: --import-csk-kmip <server> <public_id> <private_id> <algorithm> <flags>

   Import a CSK from an HSM.

.. option:: -h, --help

   Print the help text (short summary with ``-h``, long help with ``--help``).

.. option:: <NAME>

   The name of the zone to add.

Options for :subcmd:`zone edit`
-------------------------------

Only the specified settings will be changed.

.. option:: --source <IP>[:<PORT>][^<TSIG_KEY_NAME>]|<ZONEFILE_PATH>

   The new source to use, in the same syntax as :subcmd:`zone add`.

.. option:: --policy <POLICY>

   The new policy to use.

.. option:: -h, --help

   Print the help text (short summary with ``-h``, long help with ``--help``).

.. option:: <NAME>

   The name of the zone to edit.

Options for :subcmd:`zone remove`
---------------------------------

.. option:: <NAME>

   The name of the zone to remove.

Options for :subcmd:`zone reload`
---------------------------------

.. option:: <NAME>

   The name of the zone to reload.

Options for :subcmd:`zone approve`
----------------------------------

.. option:: <--unsigned|--signed>

   Whether the zone to approve is at the unsigned or signed review stage.

.. option:: <NAME>

   The name of the zone to approve.

.. option:: <SERIAL>

   The serial number of the zone to approve.

Options for :subcmd:`zone reject`
---------------------------------

.. option:: <--unsigned|--signed>

   Whether the zone to reject is at the unsigned or signed review stage.

.. option:: <NAME>

   The name of the zone to reject.

.. option:: <SERIAL>

   The serial number of the zone to reject.

Options for :subcmd:`zone override`
-----------------------------------

.. versionadded:: 0.1.0-beta1

.. option:: <--unsigned|--signed>

   Whether the zone to override is at the unsigned or signed review stage.

.. option:: <NAME>

   The name of the zone to override.

Options for :subcmd:`zone status`
---------------------------------

.. _zone-status-detailed:
.. option:: --detailed

   Print detailed information about the zone, including a zone's DNSSEC key identifiers
   in use, as well as the new DNSKEY records during :term:`key rolls <Key rollover>`.

.. option:: <NAME>

   The name of the zone to report the status of.

Options for :subcmd:`zone reset`
---------------------------------

.. versionadded:: 0.1.0-beta1

.. option:: <NAME>

   The name of the zone to reset the pipeline of.

Options for :subcmd:`zone maintenance`
--------------------------------------

.. option:: <enable|disable>

   Whether maintenance mode should be enabled or disabled.
 
.. option:: <NAME>

   The name of the zone to toggle maintenance mode of.

See Also
--------

https://cascade.docs.nlnetlabs.nl
    Cascade online documentation

**cascade**\ (1)
    :doc:`cascade`

**cascaded**\ (1)
    :doc:`cascaded`

**cascaded-config.toml**\ (5)
    :doc:`cascaded-config.toml`

**cascaded-policy.toml**\ (5)
    :doc:`cascaded-policy.toml`
