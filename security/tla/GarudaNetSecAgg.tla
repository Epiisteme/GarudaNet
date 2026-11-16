------------------------- MODULE GarudaNetSecAgg -------------------------
(***************************************************************************)
(* Echo and release rules of the GarudaNet secure-aggregation unmask       *)
(* rounds.                                                                 *)
(*                                                                         *)
(* The model checks the one argument on which input privacy rests and      *)
(* that a pen-and-paper proof most easily gets wrong: an aggregator that   *)
(* controls the network, and may collude with some sensors, must not be    *)
(* able to strip every mask from an honest sensor's input.                 *)
(*                                                                         *)
(* Each sensor shares two secrets with the roster, threshold T of N:       *)
(*   b  the self-mask seed, released by holders for a roster SURVIVOR;     *)
(*   a  the recovery seed, released by holders for a roster DROPOUT.       *)
(* Knowing a(u) reveals the pairwise mask seeds between u and every peer.  *)
(* A sensor's masked input hides its reading unless the adversary knows    *)
(* its b and every pairwise seed in its mask set.                          *)
(*                                                                         *)
(* The adversary is the transition relation itself: it chooses which       *)
(* participant set every honest sensor is told to mask against and which   *)
(* roster every honest sensor is shown, in any order and with no           *)
(* consistency between sensors. Corrupt sensors echo every roster to       *)
(* everybody and hand over every share they hold. Cryptography is          *)
(* abstracted: sealed shares, echo tags and pairwise keys are unforgeable  *)
(* and reveal nothing. Those assumptions are discharged by the hybrid      *)
(* argument in security/secagg-privacy.md, not here.                       *)
(*                                                                         *)
(* The four switches are the rules of SecAggNode::echo and                 *)
(* SecAggNode::release in backend/src/aggregation.rs. Turning one off, or  *)
(* choosing T with 2T <= N + C, yields a mutant that TLC must refute.      *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Nodes,              \* roster of the mask-key generation
    Corrupt,            \* sensors colluding with the aggregator
    T,                  \* reconstruction threshold
    EchoQuorum,         \* echoes a sensor needs before it releases (code: T)
    SingleEcho,         \* a sensor echoes and releases one roster per epoch
    SurvivorsOnly,      \* only roster survivors echo and release
    CheckParticipants   \* the roster must name the set the sensor masked against

ASSUME /\ Corrupt \subseteq Nodes
       /\ T \in Nat
       /\ EchoQuorum \in Nat
       /\ SingleEcho \in BOOLEAN
       /\ SurvivorsOnly \in BOOLEAN
       /\ CheckParticipants \in BOOLEAN

Honest == Nodes \ Corrupt

\* Honest sensors are interchangeable, so TLC may explore one state per orbit.
HonestSymmetry == Permutations(Honest)

\* A roster names the participants p every survivor masked against and the
\* survivors s whose masked inputs enter the sum. SurvivorRoster::validate.
Rosters == { r \in [p : SUBSET Nodes, s : SUBSET Nodes] :
                /\ r.s \subseteq r.p
                /\ Cardinality(r.s) >= T }

VARIABLES
    masked,     \* masked[h]: participant set h masked against, {} before
    echoed,     \* echoed[h]: rosters h has echoed
    released    \* released[h]: rosters h has released shares for

vars == <<masked, echoed, released>>

Init ==
    /\ masked = [h \in Honest |-> {}]
    /\ echoed = [h \in Honest |-> {}]
    /\ released = [h \in Honest |-> {}]

\* Round 2. SecAggNode::mask: once per epoch, own id included, at least T.
Mask(h, P) ==
    /\ masked[h] = {}
    /\ h \in P
    /\ Cardinality(P) >= T
    /\ masked' = [masked EXCEPT ![h] = P]
    /\ UNCHANGED <<echoed, released>>

Eligible(k, r) == IF SurvivorsOnly THEN k \in r.s ELSE k \in r.p

\* Round 3. SecAggNode::echo.
Echo(h, r) ==
    /\ masked[h] # {}
    /\ Eligible(h, r)
    /\ CheckParticipants => masked[h] = r.p
    /\ r \notin echoed[h]
    /\ SingleEcho => echoed[h] = {}
    /\ echoed' = [echoed EXCEPT ![h] = @ \cup {r}]
    /\ UNCHANGED <<masked, released>>

\* Echo tags are keyed between pairs of sensors. A corrupt sensor can
\* produce a valid tag for any roster; nobody can forge an honest one.
Echoers(r) ==
    { k \in Nodes : /\ Eligible(k, r)
                    /\ \/ k \in Corrupt
                       \/ k \in Honest /\ r \in echoed[k] }

\* Round 4. SecAggNode::release: for an echoed roster, after enough
\* eligible sensors (the releasing sensor included) echoed the same roster.
Release(h, r) ==
    /\ r \in echoed[h]
    /\ r \notin released[h]
    /\ Cardinality(Echoers(r)) >= EchoQuorum
    /\ released' = [released EXCEPT ![h] = @ \cup {r}]
    /\ UNCHANGED <<masked, echoed>>

Next ==
    \E h \in Honest :
        \/ \E P \in SUBSET Nodes : Mask(h, P)
        \/ \E r \in Rosters : Echo(h, r) \/ Release(h, r)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
\* Adversary knowledge. Every corrupt sensor holds one share of every
\* secret. An honest holder contributes a share of v's self-mask seed if it
\* released for a roster in which v survives, and a share of v's recovery
\* seed if it released for a roster in which v dropped.

SelfShares(v) ==
    Cardinality(Corrupt)
    + Cardinality({ h \in Honest : \E r \in released[h] : v \in r.s })

RecoveryShares(v) ==
    Cardinality(Corrupt)
    + Cardinality({ h \in Honest : \E r \in released[h] : v \in r.p \ r.s })

SelfKnown(v) == SelfShares(v) >= T
RecoveryKnown(v) == RecoveryShares(v) >= T

\* The pairwise seed of (v, u) is known if the peer is corrupt or either
\* end's recovery seed has been reconstructed.
PairKnown(v, u) == u \in Corrupt \/ RecoveryKnown(v) \/ RecoveryKnown(u)

\* The reading of v is exposed when every mask on its input is known.
Exposed(v) ==
    /\ masked[v] # {}
    /\ SelfKnown(v)
    /\ \A u \in masked[v] \ {v} : PairKnown(v, u)

----------------------------------------------------------------------------
\* Safety properties.

TypeOK ==
    /\ masked \in [Honest -> SUBSET Nodes]
    /\ echoed \in [Honest -> SUBSET Rosters]
    /\ released \in [Honest -> SUBSET Rosters]

\* Every honest release in the epoch refers to one roster.
UniqueRoster ==
    \A g, h \in Honest : \A q \in released[g] : \A r \in released[h] : q = r

\* The adversary never holds both secrets of one honest sensor.
NeverBoth == \A v \in Honest : ~(SelfKnown(v) /\ RecoveryKnown(v))

\* No honest reading is individually unmasked. NeverBoth alone does not
\* imply this: see GarudaNetSecAgg_mutant_no_echo_quorum.cfg.
NoExposure == \A v \in Honest : ~Exposed(v)

----------------------------------------------------------------------------
\* Reachability targets. Each is stated as an invariant that TLC must
\* VIOLATE, which shows the safety properties above are not vacuous: the
\* protocol does reconstruct survivors' self-mask seeds and dropouts'
\* recovery seeds in ordinary runs.

NoSelfSeedRecovered == \A v \in Honest : ~SelfKnown(v)
NoRecoverySeedRecovered == \A v \in Honest : ~RecoveryKnown(v)

=============================================================================
