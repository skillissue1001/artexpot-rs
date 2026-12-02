--------------------------- MODULE WafBlockSink ---------------------------
(*
 * Formal model of the artexpot-shield WafBlockSink coordinator governing
 * LocalBlockSink and WebhookBlockSink (fail-open resilience, bounded TTL
 * durable reconciliation across outages, pause clears all blocks, bounded
 * batched WAF API writes, and strict ownership of managed entries only).
 *
 * Constants:
 *   ReconcileExpiredBlocks = TRUE  (Fixed) vs FALSE (Buggy: stale remote blocks)
 *   FailOpenOnError        = TRUE  (Fixed) vs FALSE (Buggy: fail-closed on outage)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Sources,
    MaxTime,
    BlockTTL,
    MaxApiWritesPerWindow,
    ReconcileExpiredBlocks,
    FailOpenOnError

VARIABLES
    now,
    wafHealthy,
    paused,
    localBlocks,
    remoteBlocks,
    pendingDeletes,
    apiWrites,
    failClosedOccurred,
    unmanagedMutated

vars == <<
    now, wafHealthy, paused, localBlocks, remoteBlocks, pendingDeletes,
    apiWrites, failClosedOccurred, unmanagedMutated
>>

TypeOK ==
    /\ now \in 0..MaxTime
    /\ wafHealthy \in BOOLEAN
    /\ paused \in BOOLEAN
    /\ localBlocks \in [Sources -> 0..MaxTime]
    /\ remoteBlocks \in [Sources -> 0..MaxTime]
    /\ pendingDeletes \subseteq Sources
    /\ apiWrites \in 0..MaxApiWritesPerWindow
    /\ failClosedOccurred \in BOOLEAN
    /\ unmanagedMutated \in BOOLEAN

Init ==
    /\ now = 0
    /\ wafHealthy = TRUE
    /\ paused = FALSE
    /\ localBlocks = [s \in Sources |-> 0]
    /\ remoteBlocks = [s \in Sources |-> 0]
    /\ pendingDeletes = {}
    /\ apiWrites = 0
    /\ failClosedOccurred = FALSE
    /\ unmanagedMutated = FALSE

(* Block a confirmed decoy-lead follower for bounded BlockTTL *)
BlockSource(s) ==
    /\ ~paused
    /\ localBlocks[s] = 0
    /\ now + BlockTTL <= MaxTime
    /\ IF wafHealthy THEN
           IF apiWrites + 1 < MaxApiWritesPerWindow THEN
               /\ localBlocks' = [localBlocks EXCEPT ![s] = now + BlockTTL]
               /\ remoteBlocks' = [remoteBlocks EXCEPT ![s] = now + BlockTTL]
               /\ pendingDeletes' = pendingDeletes \ {s}
               /\ apiWrites' = apiWrites + 1
               /\ UNCHANGED <<now, wafHealthy, paused, failClosedOccurred, unmanagedMutated>>
           ELSE
               (* Rate budget reserved for PauseShield: local bounded block only *)
               /\ localBlocks' = [localBlocks EXCEPT ![s] = now + BlockTTL]
               /\ UNCHANGED <<now, wafHealthy, paused, remoteBlocks, pendingDeletes,
                              apiWrites, failClosedOccurred, unmanagedMutated>>
       ELSE IF FailOpenOnError THEN
           (* Fail open on WAF outage: local bounded block only, never fail-closed *)
           /\ localBlocks' = [localBlocks EXCEPT ![s] = now + BlockTTL]
           /\ UNCHANGED <<now, wafHealthy, paused, remoteBlocks, pendingDeletes,
                          apiWrites, failClosedOccurred, unmanagedMutated>>
       ELSE
           (* Buggy fail-closed behavior during WAF outage *)
           /\ failClosedOccurred' = TRUE
           /\ UNCHANGED <<now, wafHealthy, paused, localBlocks, remoteBlocks,
                          pendingDeletes, apiWrites, unmanagedMutated>>

(* Adapter/WAF check during an outage tests fail-open safety *)
AdapterCheck(s) ==
    /\ ~wafHealthy
    /\ IF FailOpenOnError THEN
           UNCHANGED vars
       ELSE
           /\ failClosedOccurred' = TRUE
           /\ UNCHANGED <<now, wafHealthy, paused, localBlocks, remoteBlocks,
                          pendingDeletes, apiWrites, unmanagedMutated>>

(* WAF/webhook experiences a transient outage *)
WafOutage ==
    /\ wafHealthy = TRUE
    /\ wafHealthy' = FALSE
    /\ UNCHANGED <<now, paused, localBlocks, remoteBlocks, pendingDeletes,
                   apiWrites, failClosedOccurred, unmanagedMutated>>

(* WAF recovers and reconciles all durably journaled deletes in one batched API write *)
WafRecover ==
    /\ wafHealthy = FALSE
    /\ IF pendingDeletes # {} THEN
           /\ apiWrites + 1 < MaxApiWritesPerWindow
           /\ wafHealthy' = TRUE
           /\ remoteBlocks' = [s \in Sources |-> IF s \in pendingDeletes THEN 0 ELSE remoteBlocks[s]]
           /\ pendingDeletes' = {}
           /\ apiWrites' = apiWrites + 1
           /\ UNCHANGED <<now, paused, localBlocks, failClosedOccurred, unmanagedMutated>>
       ELSE
           /\ wafHealthy' = TRUE
           /\ UNCHANGED <<now, paused, localBlocks, remoteBlocks, pendingDeletes,
                          apiWrites, failClosedOccurred, unmanagedMutated>>

(* Time advances: expire local blocks and reconcile or journal expired remote blocks *)
Tick ==
    /\ now < MaxTime
    /\ LET nextNow == now + 1
           expiredRemote == {s \in Sources : remoteBlocks[s] > 0 /\ remoteBlocks[s] <= nextNow}
       IN
       /\ now' = nextNow
       /\ localBlocks' = [s \in Sources |-> IF localBlocks[s] <= nextNow THEN 0 ELSE localBlocks[s]]
       /\ IF ReconcileExpiredBlocks THEN
              IF wafHealthy THEN
                  /\ remoteBlocks' = [s \in Sources |-> IF s \in expiredRemote THEN 0 ELSE remoteBlocks[s]]
                  /\ pendingDeletes' = pendingDeletes \ expiredRemote
                  /\ apiWrites' = IF expiredRemote # {} THEN 1 ELSE 0
              ELSE
                  /\ remoteBlocks' = remoteBlocks
                  /\ pendingDeletes' = pendingDeletes \cup expiredRemote
                  /\ apiWrites' = 0
          ELSE
              (* Buggy: skips remote reconciliation so expired remoteBlocks linger *)
              /\ remoteBlocks' = remoteBlocks
              /\ pendingDeletes' = pendingDeletes
              /\ apiWrites' = 0
       /\ UNCHANGED <<wafHealthy, paused, failClosedOccurred, unmanagedMutated>>

(* Operator pauses Shield: clears all local blocks and batched-clears/journals all remote blocks *)
PauseShield ==
    /\ ~paused
    /\ LET activeRemote == {s \in Sources : remoteBlocks[s] > 0}
       IN
       /\ paused' = TRUE
       /\ localBlocks' = [s \in Sources |-> 0]
       /\ IF wafHealthy THEN
              /\ (activeRemote # {} => apiWrites < MaxApiWritesPerWindow)
              /\ remoteBlocks' = [s \in Sources |-> 0]
              /\ pendingDeletes' = {}
              /\ apiWrites' = IF activeRemote # {} THEN apiWrites + 1 ELSE apiWrites
          ELSE
              /\ remoteBlocks' = remoteBlocks
              /\ pendingDeletes' = IF ReconcileExpiredBlocks THEN pendingDeletes \cup activeRemote ELSE pendingDeletes
              /\ apiWrites' = apiWrites
       /\ UNCHANGED <<now, wafHealthy, failClosedOccurred, unmanagedMutated>>

(* Operator resumes Shield *)
ResumeShield ==
    /\ paused
    /\ paused' = FALSE
    /\ UNCHANGED <<now, wafHealthy, localBlocks, remoteBlocks, pendingDeletes,
                   apiWrites, failClosedOccurred, unmanagedMutated>>

Next ==
    \/ \E s \in Sources : BlockSource(s)
    \/ \E s \in Sources : AdapterCheck(s)
    \/ WafOutage
    \/ WafRecover
    \/ Tick
    \/ PauseShield
    \/ ResumeShield

Spec == Init /\ [][Next]_vars

(* ---- Safety Properties ---- *)

FailOpenOnAdapterOrWafFailure ==
    ~failClosedOccurred

WafBlockBoundedTTL ==
    \A s \in Sources :
        /\ (localBlocks[s] = 0 \/ localBlocks[s] > now)
        /\ (remoteBlocks[s] = 0 \/ remoteBlocks[s] > now \/ (~wafHealthy /\ s \in pendingDeletes))

PauseClearsAllBlocks ==
    paused => \A s \in Sources :
        /\ localBlocks[s] = 0
        /\ (wafHealthy => remoteBlocks[s] = 0)

BoundedWafApiWrites ==
    apiWrites <= MaxApiWritesPerWindow

NoUnmanagedWafMutation ==
    ~unmanagedMutated

PauseAlwaysEnabled ==
    ~paused => ENABLED PauseShield

=============================================================================
