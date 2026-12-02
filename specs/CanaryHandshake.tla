--------------------------- MODULE CanaryHandshake ---------------------------
(*
 * Formal model of canary registration, unregistration, replay protection, and
 * one-shot MODP-2048 DH handshake coordination between server and operator CLI.
 *
 * Upstream reference: NebuSec/ArtexPot @ 45e6add:
 *   - c2/server.py handshake() lines 136-187 (process-local threading.Lock only)
 *   - c2/c2ctl.py  R_REG       lines 240-249 (separate OS process, no flock)
 *   - c2/c2ctl.py  R_UNREG     lines 265-271 (separate OS process, no flock)
 *
 * Constants:
 *   CrossProcessLock = FALSE models upstream ArtexPot (no flock between server & c2ctl)
 *   CrossProcessLock = TRUE  models artexpot-rs (exclusive flock across server & ctl)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Clients,
    MaxSessions,
    MaxTime,
    CrossProcessLock

VARIABLES
    now,
    regState,
    regGen,
    regUsed,
    regExpiry,
    seenA,
    acceptedByClient,
    hsPhase,
    hsClient,
    hsSnapGen,
    hsSnapUsed,
    hsSnapExpiry,
    sessionsPerGen,
    unregisteredGens,
    zombieResurrection,
    lostForceReg,
    expiredAccepted

vars == <<
    now, regState, regGen, regUsed, regExpiry, seenA, acceptedByClient,
    hsPhase, hsClient, hsSnapGen, hsSnapUsed, hsSnapExpiry,
    sessionsPerGen, unregisteredGens, zombieResurrection, lostForceReg, expiredAccepted
>>

MaxGen == 2

TypeOK ==
    /\ now \in 0..MaxTime
    /\ regState \in {"absent", "active"}
    /\ regGen \in 0..MaxGen
    /\ regUsed \in 0..(MaxSessions + 1)
    /\ regExpiry \in 0..MaxTime
    /\ seenA \subseteq Clients
    /\ acceptedByClient \in [Clients -> 0..2]
    /\ hsPhase \in {"idle", "loaded"}
    /\ hsClient \in Clients \cup {"none"}
    /\ hsSnapGen \in 0..MaxGen
    /\ hsSnapUsed \in 0..(MaxSessions + 1)
    /\ hsSnapExpiry \in 0..MaxTime
    /\ sessionsPerGen \in [1..MaxGen -> 0..(MaxSessions + 1)]
    /\ unregisteredGens \subseteq (1..MaxGen)
    /\ zombieResurrection \in BOOLEAN
    /\ lostForceReg \in BOOLEAN
    /\ expiredAccepted \in BOOLEAN

Init ==
    /\ now = 0
    /\ regState = "active"
    /\ regGen = 1
    /\ regUsed = 0
    /\ regExpiry = 1
    /\ seenA = {}
    /\ acceptedByClient = [c \in Clients |-> 0]
    /\ hsPhase = "idle"
    /\ hsClient = "none"
    /\ hsSnapGen = 0
    /\ hsSnapUsed = 0
    /\ hsSnapExpiry = 0
    /\ sessionsPerGen = [g \in 1..MaxGen |-> 0]
    /\ unregisteredGens = {}
    /\ zombieResurrection = FALSE
    /\ lostForceReg = FALSE
    /\ expiredAccepted = FALSE

(* Logical clock advance *)
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<regState, regGen, regUsed, regExpiry, seenA, acceptedByClient,
                   hsPhase, hsClient, hsSnapGen, hsSnapUsed, hsSnapExpiry,
                   sessionsPerGen, unregisteredGens, zombieResurrection, lostForceReg, expiredAccepted>>

(*
 * c2/c2ctl.py R_UNREG (lines 265-271):
 * Operator removes reg/<canary>.json.
 * Under CrossProcessLock = TRUE, blocked while a handshake holds the flock.
 *)
Unregister ==
    /\ regState = "active"
    /\ IF CrossProcessLock THEN hsPhase = "idle" ELSE TRUE
    /\ regState' = "absent"
    /\ unregisteredGens' = unregisteredGens \cup {regGen}
    /\ UNCHANGED <<now, regGen, regUsed, regExpiry, seenA, acceptedByClient,
                   hsPhase, hsClient, hsSnapGen, hsSnapUsed, hsSnapExpiry,
                   sessionsPerGen, zombieResurrection, lostForceReg, expiredAccepted>>

(*
 * c2/c2ctl.py R_REG with --force (lines 240-249):
 * Operator installs a fresh registration (new K_c, used = 0, new expiry).
 * Under CrossProcessLock = TRUE, serialized by the same flock as handshake.
 *)
ForceRegister ==
    /\ regGen < MaxGen
    /\ IF CrossProcessLock THEN hsPhase = "idle" ELSE TRUE
    /\ regState' = "active"
    /\ regGen' = regGen + 1
    /\ regUsed' = 0
    /\ regExpiry' = MaxTime
    /\ UNCHANGED <<now, seenA, acceptedByClient,
                   hsPhase, hsClient, hsSnapGen, hsSnapUsed, hsSnapExpiry,
                   sessionsPerGen, unregisteredGens, zombieResurrection, lostForceReg, expiredAccepted>>

(*
 * c2/server.py handshake() lines 137-162:
 * Server checks replay (SEENA), reads reg/<canary>.json, checks expiry & used < max.
 * Records hA in SEENA and captures the registration snapshot before DH math & write-back.
 *)
HandshakeLoad(c) ==
    /\ hsPhase = "idle"
    /\ c \notin seenA
    /\ regState = "active"
    /\ now < regExpiry
    /\ regUsed < MaxSessions
    /\ seenA' = seenA \cup {c}
    /\ hsPhase' = "loaded"
    /\ hsClient' = c
    /\ hsSnapGen' = regGen
    /\ hsSnapUsed' = regUsed
    /\ hsSnapExpiry' = regExpiry
    /\ UNCHANGED <<now, regState, regGen, regUsed, regExpiry, acceptedByClient,
                   sessionsPerGen, unregisteredGens, zombieResurrection, lostForceReg, expiredAccepted>>

(*
 * c2/server.py handshake() lines 169-187:
 * Server finishes DH exponentiation, increments reg["used"], writes reg/<canary>.json,
 * and opens a live session.
 * Without CrossProcessLock, c2ctl unregister or register --force may have mutated
 * reg/<canary>.json in between HandshakeLoad and HandshakeCommit!
 *)
HandshakeCommit ==
    /\ hsPhase = "loaded"
    /\ LET c == hsClient
           g == hsSnapGen
       IN /\ zombieResurrection' = (zombieResurrection \/ (regState = "absent") \/ (g \in unregisteredGens))
          /\ lostForceReg' = (lostForceReg \/ (regState = "active" /\ regGen > g))
          /\ expiredAccepted' = (expiredAccepted \/ (now >= hsSnapExpiry /\ ~CrossProcessLock))
          /\ regState' = "active"
          /\ regGen' = g
          /\ regUsed' = hsSnapUsed + 1
          /\ regExpiry' = hsSnapExpiry
          /\ acceptedByClient' = [acceptedByClient EXCEPT ![c] = @ + 1]
          /\ sessionsPerGen' = [sessionsPerGen EXCEPT ![g] = @ + 1]
          /\ hsPhase' = "idle"
          /\ hsClient' = "none"
          /\ hsSnapGen' = 0
          /\ hsSnapUsed' = 0
          /\ hsSnapExpiry' = 0
          /\ UNCHANGED <<now, seenA, unregisteredGens>>

(*
 * Replayed DH public value A is refused without opening a session (line 137-139).
 *)
HandshakeRejectReplay(c) ==
    /\ hsPhase = "idle"
    /\ c \in seenA
    /\ UNCHANGED vars

Next ==
    \/ Tick
    \/ Unregister
    \/ ForceRegister
    \/ \E c \in Clients : HandshakeLoad(c)
    \/ HandshakeCommit
    \/ \E c \in Clients : HandshakeRejectReplay(c)

Spec == Init /\ [][Next]_vars

(* ---- Safety Properties (Promises) ---- *)

BoundedSessionsPerGen ==
    \A g \in 1..MaxGen : sessionsPerGen[g] <= MaxSessions

NoReplayAccepted ==
    \A c \in Clients : acceptedByClient[c] <= 1

NoZombieRegistration == ~zombieResurrection

NoLostForceRegister == ~lostForceReg

NoExpiredAccepted == ~expiredAccepted

=============================================================================
