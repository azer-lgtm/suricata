:orphan:

#########################################
ADR for selective EVE log reloading
#########################################

Status
******

Accepted and implemented. See :doc:`logger-reload` for the architecture and
operator-visible behavior.

Agreed scope
************

The command takes one instance ID and rereads the configured YAML to
enable or disable that EVE output. Only instances with a unique ID and
``reload: yes`` qualify.

Each ID must match ``[a-z][a-z0-9]{0,31}`` in full. This single-word
format prevents the client from accepting extra words as part of the
last string argument. Keep validation specific to this command and its
configured IDs so other commands can still accept spaces.

Check the mapping structure and relevant boolean fields of every disabled
output at startup, including existing configurations. Check reload eligibility
only for opted-in outputs. Also reject an explicitly configured filename that
is empty or not a scalar on disabled outputs. This avoids extracting full
validators for unrelated modules. These checks must not open files, create
directories or execute scripts. Runtime permission and storage errors remain
possible.

Find duplicate IDs against the complete startup output list before initializing
any reloadable instance. In permissive startup mode, skip every conflicting
entry so configuration order cannot decide which instance becomes reloadable.

New startup checks follow ``engine.init-failure-fatal``. In strict mode
an invalid entry stops startup. Otherwise warn, skip that entry and keep
it out of the reload registry. Existing fatal checks remain in force.

Decision on reload scope
************************

Startup determines eligibility and fixes the destination and event
settings. After matching the ID, the command reads only ``enabled``
from YAML. A final startup value set with ``--set`` retains precedence
for that instance, even when YAML entries move. The command ignores
other edits even when the requested state changes.
Comparing entire configuration trees would add maintenance and reject
edits that have no effect on this command. Document this limit so that
operators know which settings require a restart.

Follow ``reload-rules`` for configuration loading. A failed main YAML
load stops the command. Errors loading additional ``--include`` files
are logged and processing continues. This keeps both commands consistent.
A valid target in the resulting configuration can still change state
even if an additional file was unavailable.

Decision on file state and recovery
***********************************

The file module derives state from the live enabled flag and file pointer
under the file lock. A separate state enum would duplicate information
and require every rotation path to keep it synchronized. A matching
request is a successful no-op only for an active or dormant instance.
If rotation leaves an enabled instance without a stream, an enable
request retries opening in append mode. This lets operators recover
after fixing permissions without changing YAML twice. A failed retry
returns an error. Ordinary loggers keep their existing rotation behavior.

Decision on dormant EVE initialization
**************************************

Require explicit reload support from every EVE event module that the
instance would register. Reject the entire reloadable instance before
initialization if any module lacks support. This prevents a rejected
instance from claiming a slot or enabling global file tracking. The
trade-off is a narrower set of eligible configurations. Extending it
requires verifying the module and its options. Ordinary outputs keep
their existing initialization path.

A dormant EVE instance configured for alerts may enable rule metadata
parsing at startup.
This costs memory and rule loading time when no other output needs it.
Waiting for activation would leave already loaded rules without metadata.
Disabling the instance must not turn off parsing for other outputs.

Preserve transaction bookkeeping while dormant. Skip EVE callbacks and
output for the dormant instance while maintaining the transaction logger
bits used by the engine. Other EVE instances must continue receiving
their events without gaps or duplicates.

Decision on in-flight events
****************************

Use the state under the file lock at write time. An event in progress
may cross a disable and re-enable cycle. These transitions are rare and
the operator accepts that timing. Avoid generation counters and worker
draining. Never replay skipped events.

Implementation consequences
***************************

* Keep the event registrations and worker contexts stable. Switching
  the shared file under its lock avoids rebuilding worker lists while
  packets are being processed. Dormant alert instances retain their
  initialized worker contexts and rule metadata bookkeeping. The reload
  capability is declared by each supported EVE event module. See
  :ref:`eve-logger-reload` for the supported event types and
  :doc:`logger-reload-extensions-adr` for exclusive ownership and file mode.
* Keep global file rotation separate. Its asynchronous acknowledgment
  cannot communicate failure of one file operation to the socket client.
* Use a temporary configuration tree. Loading into the global root risks
  changing unrelated options. A new prefix on every command also needs
  lifetime management to avoid retaining old configurations.
* Share validation with initialization. Running the normal initializer
  as a probe can create directories, change file modes or execute code.
  Duplicate validators would drift when new options are introduced.
