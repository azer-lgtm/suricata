:orphan:

############################
Reloading one EVE log output
############################

Architecture and behavior. See :doc:`logger-reload-adr` for the recorded
design decisions.

Scope
*****

An operator edits ``enabled`` in the active Suricata YAML file, then runs
``suricatasc -c "reload-loggers audit"``. Here ``audit`` is an example of a
user-assigned ``id`` on one top-level output. The command requires exactly
one ID. A missing ID never selects all outputs. The internal ``LoggerId``
identifies logger types and cannot distinguish two EVE instances.

Use one word of 1 to 32 ASCII characters for the ID. Start with a
lowercase letter and use only lowercase letters and digits after it.
For example, ``audit2`` is valid. Reject ``Audit``, ``2audit``, ``audit-log``
and ``audit extra``. Match the entire ID exactly.

Example of a dormant EVE instance in suricata.yaml

.. code-block:: yaml

   outputs:
     - eve-log:
         id: audit
         reload: yes
         enabled: no
         filetype: regular
         threaded: no
         append: yes
         filename: audit.json
         types:
           - alert

Ordinary outputs can omit ``id`` and ``reload``. Explicit ``reload: yes``
requires a unique nonempty ``id`` at startup. Adding the opt-in or creating
a new instance after startup requires restarting Suricata.

The command reloads only ``enabled``. Other settings keep their startup
values. For example, if you change ``enabled`` to ``yes`` and ``filename`` to
``new.json`` in the example above, the command opens ``audit.json``.
Restart Suricata to apply the new filename or other configuration edits.
Startup command-line overrides retain precedence. If ``--set`` fixed
``enabled`` for this instance, editing YAML cannot change its state.

Only a regular, non-threaded EVE file qualifies. An EVE
instance owns its event types as a group. No individual event type, fast
log, socket, Redis output or plugin destination can be reloaded.

Determine eligibility from the effective startup settings. EVE uses
``filetype`` first, then the legacy ``type`` if ``filetype`` is absent.
Both ``file`` and ``regular`` select a regular file. With neither key set,
EVE defaults to a regular file. The defaults for ``threaded`` and ``append``
are ``no`` and ``yes`` respectively. A reloadable instance must omit
``sensor-id`` and leave ``ethernet`` disabled because these settings affect
shared engine state.

With ``append: no``, an enabled output truncates its file at startup.
Runtime opens always append. See :doc:`logger-reload-extensions` for file
lifetime and exclusive event ownership.

Existing behavior
*****************

* `Output startup`_ skips entries without a true enabled value before
  calling their initializers. A failed initialization can warn and skip
  or terminate under the `startup error policy`_. Some `EVE checks`_
  already terminate directly.
* `File setup`_ opens the file and registers rotation and maintenance.
  `Socket reopen`_ signals all registered files and replies immediately.
  A write or heartbeat handles the request. `Reopen`_ closes the old
  stream before opening its replacement, so failure can leave no stream.

Implemented flow
****************

.. code-block:: text

   Startup YAML -> check disabled entry structure and reload eligibility
                -> ordinary output -> existing enable and setup path
                -> reloadable EVE -> fixed event types and shared context
                                      | enabled      | disabled
                                      v              v
                                    open           dormant

   reload-loggers ID -> find startup instance -> read isolated YAML
                     -> match exactly one ID -> read enabled
                        | error              | valid
                        v                    v
                     report failure       apply under file lock -> reply

#. Validate configuration without invoking arbitrary output initializers.
   Check the structure and boolean fields of every disabled output.
   Check reload eligibility only for outputs that opt in. Preserve handling
   for ordinary enabled outputs. Never execute disabled Lua scripts.
   Use ``FatalErrorOnInit`` for new checks. When it returns, skip the
   invalid entry and reject later commands targeting it. For duplicate
   IDs, detect all conflicts before registering any matching instance.
#. Before initializing a reloadable EVE instance, check its ID against the
   complete outputs list so every duplicate is skipped in permissive mode.
   Resolve every event module it would register. Each must explicitly declare
   reload support. See :ref:`eve-logger-reload` for the supported event
   types. No other event type gains support by default.
   Reject the entire entry under the startup policy if any module lacks
   support. Include the ID and offending type in the diagnostic. Apply
   this check for both initial states. Reject unsafe sensor-id overrides.
   Allow alert initialization to enable rule metadata
   parsing at startup so rules retain metadata for later activation.
   Keep parsing enabled when the instance goes dormant.
   Reserve the anomaly and drop slots during initialization even for
   dormant instances. Duplicate owners are fatal under both policies.
   Keep ``files`` excluded because it changes global file tracking.
#. Bind a unique, case-sensitive ID to a stable EVE context at startup.
   Register its event handlers before workers start. A dormant instance
   must skip `EVE callbacks`_
   and suppress writes, flushes and rotation, including heartbeat and
   global reopen requests. Recheck state under the lock before writing.
   Keep the `transaction bookkeeping`_ intact so inactive periods do
   not cause replay or interfere with another instance of the same type.
#. Register ``reload-loggers`` with ``UNIX_CMD_TAKE_ARGS`` in the Unix
   socket manager except in ``RUNMODE_UNIX_SOCKET``, where queued PCAP
   jobs have separate output lifetimes. Add the ID to the
   `client command table`_. Apply the same full ID check at startup,
   in suricatasc and on the server.
   Reject extra arguments even when the client treats trailing words
   as part of the ID. Keep other command parsing unchanged.
   Keep the existing Unix socket dispatcher. If ``arguments`` is absent
   or is not a JSON object, it closes the connection before dispatch.
   For an object, the handler requires exactly one field, ``id``. Return
   ``NOK`` with a reason and the ID when available for handler errors.
   Return ``OK`` only after a successful operation or healthy no-op.
#. Serialize reloads and protect context lifetime during shutdown.
   Follow the `rule reload`_ path for configuration loading. Load the
   main YAML into a temporary tree. Return ``NOK`` if that load fails,
   including errors propagated from YAML includes. Then process extra
   ``--include`` files in order. As with ``reload-rules``, let the loader
   log errors and continue processing the remaining files. Keep the live
   configuration root intact and free temporary data on all exits.
#. Find the EVE entry by ID in the resulting tree even if entries move.
   Reject a missing or ambiguous match or a missing or invalid ``enabled``
   value. Ignore all other settings.
   Preserve any final value of ``enabled`` on the startup instance. A
   temporary YAML tree alone does not capture command-line overrides.
   Compare the effective state with the live state under the file lock.
#. Enable by preparing the append stream before publishing it. Disable
   by flushing under the `file lock`_, detaching the stream and closing
   it. Keep the prior state on validation, open or flush failure. Report
   a close failure with the actual resulting state since a closed stream
   cannot safely be reused. Reply only after the operation completes.

File state and recovery
***********************

Read the live enabled flag and file pointer together under ``fp_mutex``.
The flag is independent of the requested YAML value. The file module
derives the state at the time of the operation.

.. list-table::
   :header-rows: 1

   * - Live state
     - Request enabled
     - Request disabled
   * - Dormant (off, no stream)
     - Open in append mode
     - Success without changes
   * - Active (on, open stream)
     - Success without changes
     - Flush and close
   * - Failed (on, no stream)
     - Retry in append mode
     - Clear the enabled flag

An open failure returns an error and preserves the prior state. Never
publish a disabled instance with an open stream. A non-null stream
does not guarantee that future writes will succeed.

The file lock determines whether an in-flight event can be written.
Skip new events while dormant. Drop an event if the instance is dormant
at the locked write. If the instance was disabled and enabled again
during processing, the event may still be written. Do not queue skipped
events or wait for all workers to finish before replying.

Implementation status
********************

The implementation is covered by the Suricata-Verify
``unix-socket/reload-loggers`` test. It exercises disabled-output startup
checks under both startup policies, duplicate IDs, eligibility errors,
Unix socket argument validation, YAML rereads and includes, append behavior,
state transitions, failed activation, startup ``--set`` precedence, two
independently reloadable EVE instances, and ``filetype`` precedence over the
legacy ``type`` setting. Focused engine tests cover flush and close failures
that are not reliable to induce through a running process. Additional stress
and platform-specific coverage remains useful before release.

Regression plan
***************

Use a running Suricata process for regression tests. Observe startup
diagnostics, Unix socket replies and log contents under traffic. Reserve
focused engine tests for failures that cannot be reproduced reliably
through the socket.

Use Suricata-Verify's ``unix-socket/hostbit-add-ip6`` as the example for
socket replies and shutdown checks, and ``eve-flow-vlan`` for filtering
EVE records from replayed traffic. Use the engine's ``LogFileRotateTest01``
as a reference for deterministic rotation tests.

* Compare stock configuration, ordinary outputs and global reopen with an
  unchanged build. Test strict and permissive startup with disabled legacy
  entries, missing or duplicate IDs, unsupported destinations, threading,
  invalid append settings and mixed event types. Check that rejected entries
  leave no partial registrations or conflicts with ordinary outputs.
* Test omitted file settings, both regular file aliases and legacy
  ``type: file``. Reject ``type: unix_stream`` when ``filetype`` is absent.
  Verify that an explicit ``filetype`` takes precedence over ``type``.
* Check that suricatasc rejects invalid input locally. Send direct socket
  requests with absent or non-object ``arguments`` and expect disconnects.
  Reconnect and verify ``NOK`` for an empty object, invalid ID or extra
  field. Confirm that none of these requests change logging behavior.
* Expect ``NOK`` and unchanged logging for unknown IDs, outputs without
  reload support, a failed main YAML load, missing or duplicate entries
  and missing or invalid enabled values.
* Remove an additional ``--include`` file after startup. Check that the
  loader logs the error and a valid target in the main file still works.
  If the missing file supplied the only matching entry, expect ``NOK``
  and unchanged logging.
* Check valid IDs of 1 and 32 characters and reject 33 characters,
  uppercase, leading digits, punctuation, non-ASCII input and whitespace.
  Verify that ``reload-loggers audit extra`` cannot change ``audit``.
* Configure a dormant EVE instance for alerts as the only output
  requesting rule metadata. Trigger a rule with known metadata after
  activation. Check that the alert includes it without a rule reload.
  Repeat after reactivation.
* Run two EVE instances with distinct IDs, separate files and a shared
  supported event type. Repeat in both configuration orders. Send
  identifiable traffic before, between and after acknowledged transitions.
  Check append preservation, buffered flush on disable, no replay after
  reactivation and no gaps, duplicates or metadata changes in the other
  instance. Allow events already in progress to cross a rapid off/on
  transition. Repeat requests and exercise shutdown during traffic.
* Use Scapy-generated FTP and HTTP sessions plus the existing Verify RDP and
  SSH captures to exercise protocol logger transitions. Check flow and stream
  counts in their own on/off/on cases; flow records are flushed during engine
  shutdown in offline replay.
* Reorder entries and change the filename, append setting and event types
  alongside ``enabled``. Confirm the startup settings remain in effect.
  Verify dormant startup, heartbeat and global reopen create neither
  files nor directories.
* Start with ``--set outputs.1.eve-log.filename=cli.json`` on the second
  output. Change its YAML filename and enable it by ID. Verify that only
  the command-line destination receives its events. Repeat after reordering
  the YAML entries and check that the other output is unaffected.
* In separate runs set ``--set outputs.1.eve-log.enabled=no`` and then
  ``yes``. Request the opposite value in YAML and reload twice. Check the
  reply and actual traffic. The disabled instance must stay dormant and
  the enabled one must keep logging. Repeat without the override to show
  that the same YAML edits work. Use the existing final-value test
  ``ConfYamlOverrideFinalTest`` as the precedence reference.
* Deny the first open, restore access and retry. Separately force a
  rotation failure. Verify that a retry fails while the path is
  unavailable, then restore access and repeat the command without editing
  YAML. Confirm logging resumes in append mode. Also disable a failed
  instance and verify that it stays dormant.
* Check that flush failure returns an error and preserves the active
  stream. Check that close failure reports the error and disabled state.

.. _Output startup:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/runmodes.c#L789-L875
.. _startup error policy:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/util-debug.h#L526-L536
.. _EVE checks:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/output-json.c#L1190-L1243
.. _File setup:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/util-logopenfile.c#L714-L734
.. _Socket reopen:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/unix-manager.c#L944-L949
.. _Reopen:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/util-logopenfile.c#L767-L793
.. _file lock:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/util-logopenfile.c#L352-L380
.. _rule reload:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/detect-engine.c#L5104-L5124
.. _client command table:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   rust/suricatasc/src/unix/commands.rs#L293
.. _EVE callbacks:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/output-json.c#L1031-L1062
.. _transaction bookkeeping:
   https://github.com/azer-lgtm/suricata/blob/
   e16087fab426e1edbc1a3ea8a75ce7e0ee76a4e4/
   src/output-tx.c#L314-L357
