------------------------ MODULE ShieldTrustAndNonce ------------------------
(*
 * Formal model of four artexpot-shield trust-boundary and replay invariants:
 *   1. EdgeNonceNotEvictedByBeacon: unauthenticated Watch beacon floods use an
 *      isolated nonce pool and can NEVER evict an active edge HMAC nonce within
 *      its replay window.
 *   2. ObserveNeverBlocksAuthz: switching mode to "observe" guarantees ext_authz
 *      (/internal/shield/check) NEVER returns 403 even when residual local
 *      blocks remain active.
 *   3. S3BridgeReplayAndBindingSafe: S3->Shield bridge escalations are
 *      replay-protected AND only escalate a source whose minted canary tag
 *      matches cred_src.
 *   4. RestartReconcilesRemoteBlocks: remote WAF blocks persisted to
 *      blocks.json are reloaded across daemon restarts and expire within
 *      bounded TTL.
 *
 * Constants:
 *   IsolateNoncePools         = TRUE (Fixed) vs FALSE (BuggyBeacon)
 *   CheckModeInAuthz          = TRUE (Fixed) vs FALSE (BuggyObserve)
 *   EnforceBridgeNonceAndBind = TRUE (Fixed) vs FALSE (BuggyS3Replay)
 *   PersistRemoteBlocks       = TRUE (Fixed) vs FALSE (unpersisted remote blocks)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Sources,
    EdgeNonces,
    BeaconNonces,
    BridgeTokens,
    MaxPoolSize,
    MaxTime,
    BlockTTL,
    IsolateNoncePools,
    CheckModeInAuthz,
    EnforceBridgeNonceAndBind,
    PersistRemoteBlocks

VARIABLES
    now,
    mode,
    edgeNonces,
    edgeActiveWindow,
    beaconNonces,
    localBlocks,
    remoteBlocksMem,
    remoteBlocksActual,
    blocksDisk,
    mintedCanary,
    bridgeSeen,
    bridgeAccepts,
    authzReturned403InObserve,
    unboundEscalation

vars == <<
    now, mode, edgeNonces, edgeActiveWindow, beaconNonces, localBlocks,
    remoteBlocksMem, remoteBlocksActual, blocksDisk, mintedCanary,
    bridgeSeen, bridgeAccepts, authzReturned403InObserve, unboundEscalation
>>

TypeOK ==
    /\ now \in 0..MaxTime
    /\ mode \in {"observe", "enforce"}
    /\ edgeNonces \in [EdgeNonces -> 0..MaxTime]
    /\ edgeActiveWindow \in [EdgeNonces -> 0..MaxTime]
    /\ beaconNonces \subseteq BeaconNonces
    /\ localBlocks \in [Sources -> 0..MaxTime]
    /\ remoteBlocksMem \in [Sources -> 0..MaxTime]
    /\ remoteBlocksActual \in [Sources -> 0..MaxTime]
    /\ blocksDisk \in [Sources -> 0..MaxTime]
    /\ mintedCanary \in [Sources -> BOOLEAN]
    /\ bridgeSeen \subseteq BridgeTokens
    /\ bridgeAccepts \in [BridgeTokens -> 0..2]
    /\ authzReturned403InObserve \in BOOLEAN
    /\ unboundEscalation \in BOOLEAN

Init ==
    /\ now = 0
    /\ mode = "observe"
    /\ edgeNonces = [n \in EdgeNonces |-> 0]
    /\ edgeActiveWindow = [n \in EdgeNonces |-> 0]
    /\ beaconNonces = {}
    /\ localBlocks = [s \in Sources |-> 0]
    /\ remoteBlocksMem = [s \in Sources |-> 0]
    /\ remoteBlocksActual = [s \in Sources |-> 0]
    /\ blocksDisk = [s \in Sources |-> 0]
    /\ mintedCanary = [s \in Sources |-> FALSE]
    /\ bridgeSeen = {}
    /\ bridgeAccepts = [t \in BridgeTokens |-> 0]
    /\ authzReturned403InObserve = FALSE
    /\ unboundEscalation = FALSE

(* Switch operating mode between observe and enforce (residual local blocks may remain) *)
SwitchMode(m) ==
    /\ m \in {"observe", "enforce"}
    /\ m # mode
    /\ mode' = m
    /\ UNCHANGED <<now, edgeNonces, edgeActiveWindow, beaconNonces, localBlocks,
                   remoteBlocksMem, remoteBlocksActual, blocksDisk, mintedCanary,
                   bridgeSeen, bridgeAccepts, authzReturned403InObserve, unboundEscalation>>

(* Accept a fresh authenticated edge HMAC nonce for its bounded replay window *)
AcceptEdgeNonce(n) ==
    /\ edgeNonces[n] = 0
    /\ now + 1 <= MaxTime
    /\ edgeNonces' = [edgeNonces EXCEPT ![n] = now + 1]
    /\ edgeActiveWindow' = [edgeActiveWindow EXCEPT ![n] = now + 1]
    /\ UNCHANGED <<now, mode, beaconNonces, localBlocks, remoteBlocksMem,
                   remoteBlocksActual, blocksDisk, mintedCanary, bridgeSeen,
                   bridgeAccepts, authzReturned403InObserve, unboundEscalation>>

(* Unauthenticated Watch beacon flood inserts a beacon nonce *)
BeaconFlood(b) ==
    /\ b \notin beaconNonces
    /\ IF IsolateNoncePools THEN
           /\ IF Cardinality(beaconNonces) >= MaxPoolSize THEN
                  \E v \in beaconNonces :
                      beaconNonces' = (beaconNonces \ {v}) \cup {b}
              ELSE
                  beaconNonces' = beaconNonces \cup {b}
           /\ UNCHANGED <<now, mode, edgeNonces, edgeActiveWindow, localBlocks,
                          remoteBlocksMem, remoteBlocksActual, blocksDisk, mintedCanary,
                          bridgeSeen, bridgeAccepts, authzReturned403InObserve, unboundEscalation>>
       ELSE
           (* Buggy shared pool: beacon flood shares capacity with active edge nonces *)
           /\ LET activeEdge == {n \in EdgeNonces : edgeNonces[n] > now}
              IN
              IF Cardinality(activeEdge) + Cardinality(beaconNonces) >= MaxPoolSize THEN
                  IF activeEdge # {} THEN
                      \E ev \in activeEdge :
                          /\ edgeNonces' = [edgeNonces EXCEPT ![ev] = 0]
                          /\ beaconNonces' = beaconNonces \cup {b}
                  ELSE
                      \E v \in beaconNonces :
                          /\ edgeNonces' = edgeNonces
                          /\ beaconNonces' = (beaconNonces \ {v}) \cup {b}
              ELSE
                  /\ edgeNonces' = edgeNonces
                  /\ beaconNonces' = beaconNonces \cup {b}
           /\ UNCHANGED <<now, mode, edgeActiveWindow, localBlocks, remoteBlocksMem,
                          remoteBlocksActual, blocksDisk, mintedCanary, bridgeSeen,
                          bridgeAccepts, authzReturned403InObserve, unboundEscalation>>

(* Mint a decoy canary credential bound to cred_src = s *)
MintCanary(s) ==
    /\ ~mintedCanary[s]
    /\ mintedCanary' = [mintedCanary EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<now, mode, edgeNonces, edgeActiveWindow, beaconNonces, localBlocks,
                   remoteBlocksMem, remoteBlocksActual, blocksDisk, bridgeSeen,
                   bridgeAccepts, authzReturned403InObserve, unboundEscalation>>

(* Enforce-mode block installs bounded local + remote WAF block and persists blocks.json *)
InstallBlock(s) ==
    /\ mode = "enforce"
    /\ localBlocks[s] = 0
    /\ now + BlockTTL <= MaxTime
    /\ localBlocks' = [localBlocks EXCEPT ![s] = now + BlockTTL]
    /\ remoteBlocksMem' = [remoteBlocksMem EXCEPT ![s] = now + BlockTTL]
    /\ remoteBlocksActual' = [remoteBlocksActual EXCEPT ![s] = now + BlockTTL]
    /\ blocksDisk' = IF PersistRemoteBlocks
                     THEN [blocksDisk EXCEPT ![s] = now + BlockTTL]
                     ELSE blocksDisk
    /\ UNCHANGED <<now, mode, edgeNonces, edgeActiveWindow, beaconNonces, mintedCanary,
                   bridgeSeen, bridgeAccepts, authzReturned403InObserve, unboundEscalation>>

(* ext_authz (/internal/shield/check) checks whether source s should be blocked with 403 *)
AuthzCheck(s) ==
    IF CheckModeInAuthz THEN
        (* Fixed: observe mode short-circuits to 200 regardless of residual localBlocks *)
        UNCHANGED vars
    ELSE IF mode = "observe" /\ localBlocks[s] > now THEN
        (* Buggy: ignores mode and returns 403 on residual local block during observe *)
        /\ authzReturned403InObserve' = TRUE
        /\ UNCHANGED <<now, mode, edgeNonces, edgeActiveWindow, beaconNonces, localBlocks,
                       remoteBlocksMem, remoteBlocksActual, blocksDisk, mintedCanary,
                       bridgeSeen, bridgeAccepts, unboundEscalation>>
    ELSE
        UNCHANGED vars

(* S3->Shield bridge escalation carrying replay token tok and claimed cred_src = s *)
S3BridgeEscalate(tok, s) ==
    IF EnforceBridgeNonceAndBind THEN
        /\ tok \notin bridgeSeen
        /\ bridgeSeen' = bridgeSeen \cup {tok}
        /\ IF mintedCanary[s] THEN
               /\ bridgeAccepts' = [bridgeAccepts EXCEPT ![tok] = @ + 1]
               /\ IF mode = "enforce" /\ localBlocks[s] = 0 /\ now + BlockTTL <= MaxTime THEN
                      /\ localBlocks' = [localBlocks EXCEPT ![s] = now + BlockTTL]
                      /\ remoteBlocksMem' = [remoteBlocksMem EXCEPT ![s] = now + BlockTTL]
                      /\ remoteBlocksActual' = [remoteBlocksActual EXCEPT ![s] = now + BlockTTL]
                      /\ blocksDisk' = IF PersistRemoteBlocks
                                       THEN [blocksDisk EXCEPT ![s] = now + BlockTTL]
                                       ELSE blocksDisk
                  ELSE
                      UNCHANGED <<localBlocks, remoteBlocksMem, remoteBlocksActual, blocksDisk>>
           ELSE
               (* Authenticated bridge request with unminted cred_src: record nonce to block replay, escalate nothing *)
               UNCHANGED <<bridgeAccepts, localBlocks, remoteBlocksMem, remoteBlocksActual, blocksDisk>>
        /\ UNCHANGED <<now, mode, edgeNonces, edgeActiveWindow, beaconNonces, mintedCanary,
                       authzReturned403InObserve, unboundEscalation>>
    ELSE
        (* Buggy: accepts replayed bridge token and/or unminted cred_src without binding check *)
        /\ bridgeAccepts[tok] < 2
        /\ bridgeAccepts' = [bridgeAccepts EXCEPT ![tok] = @ + 1]
        /\ unboundEscalation' = (unboundEscalation \/ ~mintedCanary[s])
        /\ UNCHANGED <<now, mode, edgeNonces, edgeActiveWindow, beaconNonces, localBlocks,
                       remoteBlocksMem, remoteBlocksActual, blocksDisk, mintedCanary,
                       bridgeSeen, authzReturned403InObserve>>

(* Daemon restart reloads blocks.json (and persisted nonces) while external WAF keeps remoteBlocksActual *)
DaemonRestart ==
    /\ remoteBlocksMem' = IF PersistRemoteBlocks THEN blocksDisk ELSE [s \in Sources |-> 0]
    /\ localBlocks' = IF PersistRemoteBlocks THEN blocksDisk ELSE [s \in Sources |-> 0]
    /\ beaconNonces' = {}
    /\ mintedCanary' = [s \in Sources |-> FALSE]
    /\ UNCHANGED <<now, mode, edgeNonces, edgeActiveWindow, remoteBlocksActual, blocksDisk,
                   bridgeSeen, bridgeAccepts, authzReturned403InObserve,
                   unboundEscalation>>
(* Logical clock advance: expires replay windows, local blocks, and daemon-tracked remote WAF blocks *)
Tick ==
    /\ now < MaxTime
    /\ LET nextNow == now + 1
           knownExpired == {s \in Sources : remoteBlocksMem[s] > 0 /\ remoteBlocksMem[s] <= nextNow}
       IN
       /\ now' = nextNow
       /\ edgeNonces' = [n \in EdgeNonces |-> IF edgeNonces[n] <= nextNow THEN 0 ELSE edgeNonces[n]]
       /\ localBlocks' = [s \in Sources |-> IF localBlocks[s] <= nextNow THEN 0 ELSE localBlocks[s]]
       /\ remoteBlocksMem' = [s \in Sources |-> IF s \in knownExpired THEN 0 ELSE remoteBlocksMem[s]]
       /\ remoteBlocksActual' = [s \in Sources |-> IF s \in knownExpired THEN 0 ELSE remoteBlocksActual[s]]
       /\ blocksDisk' = [s \in Sources |-> IF s \in knownExpired THEN 0 ELSE blocksDisk[s]]
       /\ UNCHANGED <<mode, edgeActiveWindow, beaconNonces, mintedCanary, bridgeSeen,
                      bridgeAccepts, authzReturned403InObserve, unboundEscalation>>

Next ==
    \/ SwitchMode("observe")
    \/ SwitchMode("enforce")
    \/ \E n \in EdgeNonces : AcceptEdgeNonce(n)
    \/ \E b \in BeaconNonces : BeaconFlood(b)
    \/ \E s \in Sources : MintCanary(s)
    \/ \E s \in Sources : InstallBlock(s)
    \/ \E s \in Sources : AuthzCheck(s)
    \/ \E tok \in BridgeTokens, s \in Sources : S3BridgeEscalate(tok, s)
    \/ DaemonRestart
    \/ Tick

Spec == Init /\ [][Next]_vars

(* ---- Safety Properties ---- *)

EdgeNonceNotEvictedByBeacon ==
    \A n \in EdgeNonces : (edgeActiveWindow[n] > now) => (edgeNonces[n] = edgeActiveWindow[n])

ObserveNeverBlocksAuthz ==
    ~authzReturned403InObserve

S3BridgeReplayAndBindingSafe ==
    /\ (\A tok \in BridgeTokens : bridgeAccepts[tok] <= 1)
    /\ ~unboundEscalation

RestartReconcilesRemoteBlocks ==
    \A s \in Sources :
        /\ (remoteBlocksActual[s] = 0 \/ remoteBlocksActual[s] > now)
        /\ (remoteBlocksActual[s] > 0 => remoteBlocksMem[s] = remoteBlocksActual[s])

=============================================================================
