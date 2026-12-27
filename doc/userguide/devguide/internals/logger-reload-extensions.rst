:orphan:

Extending EVE logger reload
###########################

See :doc:`logger-reload-extensions-adr` for the agreed decisions.
The :doc:`logger-reload` command toggles the entire instance. Event
selection stays fixed at startup.

File lifetime
*************

Only startup may truncate a file. A dormant output
leaves any existing file untouched, even on its first later activation.

.. code-block:: text

   Startup
       +-- disabled ----------------------> dormant, no filesystem access
       +-- enabled
              +-- append yes -------------> open for append
              +-- append no --------------> verify, prepare, truncate
                                                  |
                                              publish stream

   Runtime
       +-- enable dormant or retry failed -> open for append
       +-- enable healthy ----------------> keep current stream
       +-- disable active ----------------> flush and close
       +-- rotate active -----------------> reopen for append

Use the existing startup append argument when opening a reloadable file.
Keep the runtime append paths and the existing file lock. No first-open
flag is needed. Changing append in YAML at runtime has no effect.

Verify the descriptor is a regular file and prepare the stream and
buffering before truncation. An earlier failure preserves the contents.
Startup truncation cannot be undone if later initialization fails.

Operators must use distinct destinations. Behavior
is undefined if outputs write to the same file, including through aliases
or time expansion. Suricata does not check for collisions. A startup truncation
can erase another output's records.

Event ownership
***************

One anomaly owner and one drop owner may coexist in
the same or different EVE outputs. A dormant owner retains its slot.
Count the packet and transaction handlers for anomaly as one owner.
Only enabled event entries claim a slot. A second owner stops startup
in both strict and permissive modes.

.. code-block:: text

   Initialize each configured event type
       |
       +-- second owner --> fail initialization in both modes
       |
       +-- one owner --> keep packet and transaction contexts registered
                            |
                            +-- dormant --> track events, suppress output
                            +-- active ---> callbacks and locked file write

Anomaly registers both packet and transaction handlers. They share the
``event_last_logged`` cursor in ``output-json-anomaly.c``. Advancing it
while dormant prevents replay for one owner.
Handle packet, parser and transaction events. Do not emit callbacks
while dormant. No per-output cursor or runtime handoff is needed.

The wildcard anomaly handler runs only when a protocol logger has
registered for that protocol. For example, without a DNS logger,
``output-tx.c`` skips DNS transactions before dispatching wildcard
handlers. This applies to ordinary and reloadable anomaly outputs.

Drop has a global mode and per-direction flags in ``output-json-drop.c``.
Preserve the IPS and real-packet checks. With ``flows: start``, mark
a direction as seen if it first drops while dormant. A later drop in
that direction does not generate a start record on activation.
A new signature-triggered drop still qualifies.
Keep the enforcement decision independent of logging. Never clear
existing direction flags on a toggle. Leave the all-packets mode alone.

A failed submodule initialization calls ``FatalError``. A parent file
may already have opened before the conflict is detected. Only the owner
releases each slot during cleanup. The stream logger owns neither slot.

Regression coverage
*******************

The Suricata-Verify case ``unix-socket/reload-loggers`` uses seeded files,
live toggles and failed rotation recovery. Its anomaly and drop scenarios
span DNS transactions and dropped flows across activation boundaries.
An ordinary output records alerts in every stage. Runs with and without
a DNS logger check the protocol dependency. Simulated IPS verifies logging
and blocked alerts without live inline forwarding. A unit test checks
signature-triggered drops in an already logged flow direction.
