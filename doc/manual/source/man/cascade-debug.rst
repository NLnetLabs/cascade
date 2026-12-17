cascade debug
=============

.. versionadded:: 0.1.0-beta1
.. 
Synopsis
--------

:program:`cascade` ``[GLOBAL OPTIONS]`` debug ``<COMMAND>``

:program:`cascade` ``[GLOBAL OPTIONS]`` :subcmd:`debug change-logging` ``[OPTIONS]``

:program:`cascade` ``[GLOBAL OPTIONS]`` debug :subcmd:`reload-log-file` ``[OPTIONS]``

Description
-----------

Debug / troubleshoot Cascade.  The sub-commands here are tools for analyzing
Cascade when lower-level problems occur.  It should be combined with analysis of
Cascade's log files.

Global Options
--------------

See :doc:`cascade` for information about global options supported by every CLI
command.

Commands
--------

.. subcmd:: debug change-logging

   Change how Cascade logs information.

   The location where logs are written to cannot be changed; but the information
   being logged can be changed.

.. subcmd:: reload-log-file

   Make Cascade reload the log file it is writing to.

   If Cascade has been configured to write logs to a file, that file will be
   reloaded. This is intended for use with external log rotation mechanisms.
   If Cascade has not been configured to write to a file, this is a no-op.

Options for :subcmd:`debug change-logging`
------------------------------------------

.. option:: -l, --level <LEVEL>

   Change the log level.  Possible values: trace, debug, info, warning, error,
   critical

.. option:: --trace-targets <TARGETS>

   Select internal Cascade modules to selectively log trace-level information
   for.  The names of such modules can be found in the log files.  All other
   modules will continue using the log level.

.. option:: -h, --help

   Print the help text (short summary with ``-h``, long help with ``--help``).

Options for :subcmd:`debug reload-log-file`
------------------------------------------

.. option:: -h, --help

   Print the help text (short summary with ``-h``, long help with ``--help``).

See Also
--------

https://cascade.docs.nlnetlabs.nl
    Cascade online documentation

**cascade**\ (1)
    :doc:`cascade`

**cascaded**\ (1)
    :doc:`cascaded`
