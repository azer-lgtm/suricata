:orphan:

ADR for extending EVE logger reload
###################################

Status
******

Accepted. This extends :doc:`logger-reload-adr`. See
:doc:`logger-reload-extensions` for the file and event lifetimes.

When does a non-append output truncate?
***************************************

Only an output enabled at startup may truncate its file. A disabled
output does no file work at startup. Every runtime open appends, including
the first activation, retries and rotation. An active enable is a no-op.

This preserves data across runtime commands and needs no first-open
state. It rules out delayed truncation and truncation at each activation,
both of which could erase records when an operator starts logging.

Who owns anomaly and drop events?
*********************************

Reserve at most one owner per type at startup, even while dormant.
One output can own both types. The two anomaly handlers share one slot.
Disabling an output preserves its ownership for later reactivation.
The default EVE output in ``suricata.yaml.in`` already enables anomaly.
Disable that entry before assigning anomaly to a separate reloadable
output.

Independent simultaneous copies require coordinated delivery or
per-instance progress. An exclusive runtime handoff instead needs
synchronized ownership changes, conflict replies and rollback on failure.
Both add complexity compared with reserving the type at startup.

Shared destinations
*******************

Behavior is undefined when destinations coincide. Operators are responsible
for separating paths. Do not introduce path matching, alias detection or
coordination between instances. A startup open can erase shared data.

Compatibility decisions
***********************

A second owner stops startup in both strict and permissive modes. Keep
the existing fatal submodule initialization path. This avoids selecting
a winner based on output order. Other eligibility errors continue to
follow the existing startup policy.

For ``flows: start``, keep the existing per-direction bookkeeping running
while the output is dormant. Suppress records and EVE plugin callbacks
during that period. Activation therefore does not create a new start for
an ongoing drop. Preserve the signature exception and leave IPS verdicts
unchanged. Counting only the first packet after activation would change
the meaning of a flow start.

For anomaly, advance the existing decoder event cursor during dormancy.
Reactivation must never replay events already consumed while disabled.
