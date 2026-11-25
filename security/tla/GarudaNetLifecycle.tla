------------------------ MODULE GarudaNetLifecycle ------------------------
EXTENDS Naturals, Integers, FiniteSets, TLC

(***************************************************************************)
(* Crash-consistency model for the GarudaNet epoch, replay, persistence,   *)
(* rekey, roster, and secure-update state machines. Cryptographic secrecy   *)
(* and authentication are modeled separately by the Tamarin theories.      *)
(***************************************************************************)

CONSTANT
  \* @type: Set(Str);
  Nodes,
  \* @type: Int;
  MaxEpoch,
  \* @type: Int;
  MaxSeq,
  \* @type: Int;
  MaxVersion,
  \* @type: Int;
  MaxInFlight,
  \* @type: Int;
  MaxTrackedPackets,
  \* @type: Int;
  Threshold,
  \* @type: Bool;
  EnableNetwork,
  \* @type: Bool;
  EnableUpdates,
  \* @type: Bool;
  EnableRekey,
  \* @type: Bool;
  EnableCrashes

ASSUME /\ Nodes # {}
       /\ Threshold \in 1..Cardinality(Nodes)
       /\ MaxEpoch \in Nat \ {0}
       /\ MaxSeq \in Nat \ {0}
       /\ MaxVersion \in Nat \ {0}
       /\ MaxInFlight \in Nat \ {0}
       /\ MaxTrackedPackets \in Nat \ {0}
       /\ EnableNetwork \in BOOLEAN
       /\ EnableUpdates \in BOOLEAN
       /\ EnableRekey \in BOOLEAN
       /\ EnableCrashes \in BOOLEAN

Epochs == 0..MaxEpoch
Seqs == 0..MaxSeq
Versions == 0..MaxVersion
Generations == 0..(MaxEpoch + 1)
NoGeneration == -1
Slots == {"A", "B"}
SlotStatuses == {"Empty", "Active", "RekeyPrepared", "KeysErased",
                  "UpdateWritten", "UpdateReady"}
Phases == {"Idle", "Joining", "Active", "RekeyPrepared", "SlotWritten",
           "CounterAdvanced", "OldKeysErased", "RekeyCommitted", "Recovering"}
EpochStatuses == {"Idle", "Pending", "Committed", "Failed"}
UpdatePhases == {"None", "Staged", "Authorized", "ImageWritten",
                 "FloorsAdvanced", "Installed"}
PacketIds == Nodes \X Epochs \X Seqs
WirePackets == Nodes \X Epochs \X Seqs \X BOOLEAN \X (1..2)
MaxJournal == MaxEpoch + (2 * MaxVersion) + 1

\* @type: Str => Str;
OtherSlot(slot) == IF slot = "A" THEN "B" ELSE "A"
\* @type: <<Str, Int, Int, Bool, Int>> => <<Str, Int, Int>>;
PacketId(packet) == <<packet[1], packet[2], packet[3]>>
\* @type: <<Str, Int, Int, Bool, Int>> => <<Str, Int, Int, Bool>>;
PrecheckId(packet) == <<packet[1], packet[2], packet[3], packet[4]>>

EmptySlot == [status |-> "Empty", epoch |-> 0, generation |-> 0,
              journal |-> 0, firmware |-> 0, config |-> 0]
InitialSlot == [status |-> "Active", epoch |-> 0, generation |-> 0,
                journal |-> 0, firmware |-> 0, config |-> 0]

VARIABLES
  \* @type: { phase: Str, resumePhase: Str, epoch: Int, previousEpoch: Int,
  \*          activeGeneration: Int, pendingGeneration: Int,
  \*          roster: Set(Str), pendingRoster: Set(Str), revoked: Set(Str),
  \*          responses: Set(Str), epochStatus: Str, lastCommitCount: Int,
  \*          volatileKeys: Set(Int), erasedGenerations: Set(Int),
  \*          operational: Bool };
  protocol,
  \* @type: { ceiling: Str -> Int, bitmap: Str -> Set(Int),
  \*          prechecked: Set(<<Str, Int, Int, Bool>>),
  \*          authenticated: Set(<<Str, Int, Int>>),
  \*          accepted: Set(<<Str, Int, Int>>),
  \*          acceptCount: <<Str, Int, Int>> -> Int };
  replay,
  \* @type: { slots: Str -> { status: Str, epoch: Int, generation: Int,
  \*                           journal: Int, firmware: Int, config: Int },
  \*          activeSlot: Str, journalHead: Int, hwCounter: Int,
  \*          counterHistory: Set(Int), bootEpoch: Int, bootFloor: Int };
  persistence,
  \* @type: { phase: Str, stagedFirmware: Int, stagedConfig: Int,
  \*          firmwareFloor: Int, configFloor: Int,
  \*          firmwareHistory: Set(Int), configHistory: Set(Int),
  \*          bootFirmware: Int, bootConfig: Int,
  \*          manifestAuthorized: Bool, imageComplete: Bool,
  \*          oldImageBootable: Bool };
  update,
  \* @type: Set(<<Str, Int, Int, Bool, Int>>);
  network
vars == <<protocol, replay, persistence, update, network>>

TypeOK ==
  /\ protocol.phase \in Phases
  /\ protocol.resumePhase \in Phases \ {"Recovering"}
  /\ protocol.epoch \in Epochs
  /\ protocol.previousEpoch \in Epochs
  /\ protocol.activeGeneration \in Generations
  /\ protocol.pendingGeneration \in Generations \cup {NoGeneration}
  /\ protocol.roster \subseteq Nodes
  /\ protocol.pendingRoster \subseteq Nodes
  /\ protocol.revoked \subseteq Nodes
  /\ protocol.responses \subseteq Nodes
  /\ protocol.epochStatus \in EpochStatuses
  /\ protocol.lastCommitCount \in 0..Cardinality(Nodes)
  /\ protocol.volatileKeys \subseteq Generations
  /\ protocol.erasedGenerations \subseteq Generations
  /\ protocol.operational \in BOOLEAN
  /\ replay.ceiling \in [Nodes -> Seqs]
  /\ replay.bitmap \in [Nodes -> SUBSET Seqs]
  /\ replay.prechecked \subseteq (Nodes \X Epochs \X Seqs \X BOOLEAN)
  /\ replay.authenticated \subseteq PacketIds
  /\ replay.accepted \subseteq PacketIds
  /\ replay.acceptCount \in [PacketIds -> 0..2]
  /\ persistence.slots \in
       [Slots -> [status : SlotStatuses, epoch : Epochs,
                  generation : Generations, journal : 0..MaxJournal,
                  firmware : Versions, config : Versions]]
  /\ persistence.activeSlot \in Slots
  /\ persistence.journalHead \in 0..MaxJournal
  /\ persistence.hwCounter \in Epochs
  /\ persistence.counterHistory \subseteq Epochs
  /\ persistence.bootEpoch \in Epochs
  /\ persistence.bootFloor \in Epochs
  /\ update.phase \in UpdatePhases
  /\ update.stagedFirmware \in Versions
  /\ update.stagedConfig \in Versions
  /\ update.firmwareFloor \in Versions
  /\ update.configFloor \in Versions
  /\ update.firmwareHistory \subseteq Versions
  /\ update.configHistory \subseteq Versions
  /\ update.bootFirmware \in Versions
  /\ update.bootConfig \in Versions
  /\ update.manifestAuthorized \in BOOLEAN
  /\ update.imageComplete \in BOOLEAN
  /\ update.oldImageBootable \in BOOLEAN
  /\ network \subseteq WirePackets

Init ==
  /\ protocol = [phase |-> "Idle", resumePhase |-> "Idle",
                  epoch |-> 0, previousEpoch |-> 0,
                  activeGeneration |-> 0, pendingGeneration |-> NoGeneration,
                  roster |-> {}, pendingRoster |-> {}, revoked |-> {},
                  responses |-> {}, epochStatus |-> "Idle",
                  lastCommitCount |-> 0, volatileKeys |-> {0},
                  erasedGenerations |-> {}, operational |-> TRUE]
  /\ replay = [ceiling |-> [n \in Nodes |-> 0],
                bitmap |-> [n \in Nodes |-> {}],
                prechecked |-> {}, authenticated |-> {}, accepted |-> {},
                acceptCount |-> [id \in PacketIds |-> 0]]
  /\ persistence = [slots |-> [s \in Slots |->
                                  IF s = "A" THEN InitialSlot ELSE EmptySlot],
                     activeSlot |-> "A", journalHead |-> 0,
                     hwCounter |-> 0, counterHistory |-> {0},
                     bootEpoch |-> 0, bootFloor |-> 0]
  /\ update = [phase |-> "None", stagedFirmware |-> 0, stagedConfig |-> 0,
                firmwareFloor |-> 0, configFloor |-> 0,
                firmwareHistory |-> {0}, configHistory |-> {0},
                bootFirmware |-> 0, bootConfig |-> 0,
                manifestAuthorized |-> FALSE, imageComplete |-> FALSE,
                oldImageBootable |-> TRUE]
  /\ network = {}

BeginJoin ==
  /\ protocol.operational
  /\ protocol.phase = "Idle"
  /\ protocol' = [protocol EXCEPT !.phase = "Joining"]
  /\ UNCHANGED <<replay, persistence, update, network>>

\* @type: Str => Bool;
AdmitNode(node) ==
  /\ protocol.operational
  /\ protocol.phase = "Joining"
  /\ node \in Nodes \ protocol.revoked
  /\ protocol' = [protocol EXCEPT !.roster = @ \cup {node}]
  /\ UNCHANGED <<replay, persistence, update, network>>

CompleteJoin ==
  /\ protocol.operational
  /\ protocol.phase = "Joining"
  /\ Cardinality(protocol.roster) >= Threshold
  /\ protocol' = [protocol EXCEPT !.phase = "Active",
                                   !.epochStatus = "Committed",
                                   !.lastCommitCount = Cardinality(protocol.roster)]
  /\ UNCHANGED <<replay, persistence, update, network>>

\* @type: Str => Bool;
RevokeNode(node) ==
  /\ protocol.operational
  /\ protocol.phase \in {"Idle", "Joining", "Active", "RekeyPrepared"}
  /\ node \in Nodes \ protocol.revoked
  /\ protocol' = [protocol EXCEPT !.revoked = @ \cup {node},
                                   !.roster = @ \ {node},
                                   !.pendingRoster = @ \ {node},
                                   !.responses = @ \ {node}]
  /\ UNCHANGED <<replay, persistence, update, network>>

PrepareRekey ==
  /\ protocol.operational
  /\ protocol.phase = "Active"
  /\ protocol.epoch < MaxEpoch
  /\ protocol.activeGeneration < MaxEpoch + 1
  /\ update.phase \in {"None", "Installed"}
  /\ protocol' = [protocol EXCEPT !.phase = "RekeyPrepared",
                                   !.pendingGeneration = protocol.activeGeneration + 1,
                                   !.pendingRoster = protocol.roster \ protocol.revoked,
                                   !.responses = {},
                                   !.epochStatus = "Pending",
                                   !.volatileKeys = @ \cup {protocol.activeGeneration + 1}]
  /\ UNCHANGED <<replay, persistence, update, network>>

\* @type: Str => Bool;
RecordRekeyResponse(node) ==
  /\ protocol.operational
  /\ protocol.phase = "RekeyPrepared"
  /\ node \in protocol.pendingRoster
  /\ protocol' = [protocol EXCEPT !.responses = @ \cup {node}]
  /\ UNCHANGED <<replay, persistence, update, network>>

FailEpoch ==
  /\ protocol.operational
  /\ protocol.phase = "RekeyPrepared"
  /\ Cardinality(protocol.responses) < Threshold
  /\ protocol' = [protocol EXCEPT !.phase = "Active",
                                   !.pendingGeneration = NoGeneration,
                                   !.pendingRoster = {}, !.responses = {},
                                   !.epochStatus = "Failed",
                                   !.volatileKeys = {protocol.activeGeneration}]
  /\ UNCHANGED <<replay, persistence, update, network>>

WriteRekeySlot ==
  LET target == OtherSlot(persistence.activeSlot)
      record == [status |-> "RekeyPrepared",
                 epoch |-> protocol.epoch + 1,
                 generation |-> protocol.pendingGeneration,
                 journal |-> persistence.journalHead + 1,
                 firmware |-> update.bootFirmware,
                 config |-> update.bootConfig]
  IN /\ protocol.operational
     /\ protocol.phase = "RekeyPrepared"
     /\ Cardinality(protocol.responses) >= Threshold
     /\ persistence.journalHead < MaxJournal
     /\ protocol' = [protocol EXCEPT !.phase = "SlotWritten"]
     /\ persistence' = [persistence EXCEPT !.slots[target] = record]
     /\ UNCHANGED <<replay, update, network>>

AdvanceCounter ==
  /\ protocol.operational
  /\ protocol.phase = "SlotWritten"
  /\ persistence.hwCounter < MaxEpoch
  /\ protocol' = [protocol EXCEPT !.phase = "CounterAdvanced"]
  /\ persistence' = [persistence EXCEPT
                        !.hwCounter = @ + 1,
                        !.counterHistory = @ \cup {persistence.hwCounter + 1}]
  /\ UNCHANGED <<replay, update, network>>

EraseOldKeys ==
  LET target == OtherSlot(persistence.activeSlot)
  IN /\ protocol.operational
     /\ protocol.phase = "CounterAdvanced"
     /\ persistence.slots[target].epoch = persistence.hwCounter
     /\ protocol' = [protocol EXCEPT !.phase = "OldKeysErased",
                                      !.volatileKeys = @ \ {protocol.activeGeneration},
                                      !.erasedGenerations = @ \cup {protocol.activeGeneration}]
     /\ persistence' = [persistence EXCEPT !.slots[target].status = "KeysErased"]
     /\ UNCHANGED <<replay, update, network>>

CommitRekey ==
  LET target == OtherSlot(persistence.activeSlot)
      record == persistence.slots[target]
  IN /\ protocol.operational
     /\ protocol.phase = "OldKeysErased"
     /\ record.status = "KeysErased"
     /\ record.epoch = persistence.hwCounter
     /\ protocol' = [protocol EXCEPT !.phase = "RekeyCommitted",
                                      !.previousEpoch = protocol.epoch,
                                      !.epoch = record.epoch,
                                      !.activeGeneration = record.generation,
                                      !.pendingGeneration = NoGeneration,
                                      !.roster = protocol.pendingRoster,
                                      !.pendingRoster = {},
                                      !.epochStatus = "Committed",
                                      !.lastCommitCount = Cardinality(protocol.responses),
                                      !.responses = {},
                                      !.volatileKeys = {record.generation}]
     /\ replay' = [replay EXCEPT
                     !.ceiling = [n \in Nodes |-> 0],
                     !.bitmap = [n \in Nodes |-> {}]]
     /\ persistence' = [persistence EXCEPT
                          !.slots[target].status = "Active",
                          !.activeSlot = target,
                          !.journalHead = record.journal]
     /\ UNCHANGED <<update, network>>

FinishRekey ==
  /\ protocol.operational
  /\ protocol.phase = "RekeyCommitted"
  /\ protocol' = [protocol EXCEPT !.phase = "Active"]
  /\ UNCHANGED <<replay, persistence, update, network>>

\* @type: <<Str, Int, Int, Bool, Int>> => Bool;
InjectPacket(packet) ==
  /\ protocol.operational
  /\ packet \in WirePackets
  /\ packet[5] = 1
  /\ Cardinality(network) < MaxInFlight
  /\ network' = network \cup {packet}
  /\ UNCHANGED <<protocol, replay, persistence, update>>

\* @type: <<Str, Int, Int, Bool, Int>> => Bool;
DuplicatePacket(packet) ==
  LET duplicate == <<packet[1], packet[2], packet[3], packet[4], 2>>
  IN /\ packet \in network
     /\ packet[5] = 1
     /\ Cardinality(network) < MaxInFlight
     /\ network' = network \cup {duplicate}
     /\ UNCHANGED <<protocol, replay, persistence, update>>

\* @type: <<Str, Int, Int, Bool, Int>> => Bool;
DropPacket(packet) ==
  /\ packet \in network
  /\ network' = network \ {packet}
  /\ UNCHANGED <<protocol, replay, persistence, update>>

\* @type: <<Str, Int, Int>> => Bool;
ReplayAcceptedPacket(id) ==
  LET packet == <<id[1], id[2], id[3], TRUE, 1>>
  IN /\ id \in replay.accepted
     /\ Cardinality(network) < MaxInFlight
     /\ network' = network \cup {packet}
     /\ UNCHANGED <<protocol, replay, persistence, update>>

\* @type: <<Str, Int, Int, Bool, Int>> => Bool;
PrecheckPacket(packet) ==
  LET id == PacketId(packet)
      checked == PrecheckId(packet)
  IN /\ protocol.operational
     /\ protocol.phase = "Active"
     /\ packet \in network
     /\ Cardinality(replay.prechecked) < MaxTrackedPackets
     /\ packet[2] = protocol.epoch
     /\ id \notin replay.accepted
     /\ packet[3] \notin replay.bitmap[packet[1]]
     /\ replay' = [replay EXCEPT !.prechecked = @ \cup {checked}]
     /\ network' = network \ {packet}
     /\ UNCHANGED <<protocol, persistence, update>>

\* @type: <<Str, Int, Int, Bool>> => Bool;
AuthenticatePacket(checked) ==
  LET id == <<checked[1], checked[2], checked[3]>>
  IN /\ checked \in replay.prechecked
     /\ checked[4] = TRUE
     /\ (id \in replay.authenticated \/
         Cardinality(replay.authenticated) < MaxTrackedPackets)
     /\ replay' = [replay EXCEPT !.prechecked = @ \ {checked},
                                    !.authenticated = @ \cup {id}]
     /\ UNCHANGED <<protocol, persistence, update, network>>

\* @type: <<Str, Int, Int, Bool>> => Bool;
RejectUnauthenticated(checked) ==
  /\ checked \in replay.prechecked
  /\ checked[4] = FALSE
  /\ replay' = [replay EXCEPT !.prechecked = @ \ {checked}]
  /\ UNCHANGED <<protocol, persistence, update, network>>

\* @type: <<Str, Int, Int>> => Bool;
CommitAuthenticatedPacket(id) ==
  LET node == id[1]
      sequence == id[3]
  IN /\ protocol.operational
     /\ protocol.phase = "Active"
     /\ id \in replay.authenticated
     /\ id[2] = protocol.epoch
     /\ id \notin replay.accepted
     /\ sequence \notin replay.bitmap[node]
     /\ replay.acceptCount[id] = 0
     /\ replay' = [replay EXCEPT
                     !.accepted = @ \cup {id},
                     !.acceptCount[id] = @ + 1,
                     !.bitmap[node] = @ \cup {sequence},
                     !.ceiling[node] = IF sequence > @ THEN sequence ELSE @]
     /\ UNCHANGED <<protocol, persistence, update, network>>

\* @type: (Int, Int) => Bool;
StageUpdate(firmware, config) ==
  /\ protocol.operational
  /\ protocol.phase = "Active"
  /\ update.phase \in {"None", "Installed"}
  /\ firmware \in Versions
  /\ config \in Versions
  /\ firmware >= update.bootFirmware
  /\ config >= update.bootConfig
  /\ firmware > update.bootFirmware \/ config > update.bootConfig
  /\ update' = [update EXCEPT !.phase = "Staged",
                                !.stagedFirmware = firmware,
                                !.stagedConfig = config,
                                !.manifestAuthorized = FALSE,
                                !.imageComplete = FALSE,
                                !.oldImageBootable = TRUE]
  /\ UNCHANGED <<protocol, replay, persistence, network>>

AuthorizeManifest ==
  /\ protocol.operational
  /\ update.phase = "Staged"
  /\ update' = [update EXCEPT !.phase = "Authorized",
                                !.manifestAuthorized = TRUE]
  /\ UNCHANGED <<protocol, replay, persistence, network>>

ReceiveCompleteImage ==
  /\ protocol.operational
  /\ update.phase = "Authorized"
  /\ update.manifestAuthorized
  /\ update' = [update EXCEPT !.imageComplete = TRUE]
  /\ UNCHANGED <<protocol, replay, persistence, network>>

WriteUpdateSlot ==
  LET target == OtherSlot(persistence.activeSlot)
      record == [status |-> "UpdateWritten", epoch |-> protocol.epoch,
                 generation |-> protocol.activeGeneration,
                 journal |-> persistence.journalHead + 1,
                 firmware |-> update.stagedFirmware,
                 config |-> update.stagedConfig]
  IN /\ protocol.operational
     /\ protocol.phase = "Active"
     /\ update.phase = "Authorized"
     /\ update.manifestAuthorized
     /\ update.imageComplete
     /\ persistence.journalHead < MaxJournal
     /\ persistence' = [persistence EXCEPT !.slots[target] = record]
     /\ update' = [update EXCEPT !.phase = "ImageWritten"]
     /\ UNCHANGED <<protocol, replay, network>>

AdvanceUpdateFloors ==
  LET target == OtherSlot(persistence.activeSlot)
  IN /\ protocol.operational
     /\ protocol.phase = "Active"
     /\ update.phase = "ImageWritten"
     /\ persistence.slots[target].status = "UpdateWritten"
     /\ protocol' = [protocol EXCEPT !.operational = FALSE,
                                      !.resumePhase = protocol.phase]
     /\ persistence' = [persistence EXCEPT
                          !.slots[target].status = "UpdateReady"]
     /\ update' = [update EXCEPT
                     !.phase = "FloorsAdvanced",
                     !.firmwareFloor = update.stagedFirmware,
                     !.configFloor = update.stagedConfig,
                     !.firmwareHistory = @ \cup {update.stagedFirmware},
                     !.configHistory = @ \cup {update.stagedConfig}]
     /\ UNCHANGED <<replay, network>>

ActivateUpdate ==
  LET target == OtherSlot(persistence.activeSlot)
      record == persistence.slots[target]
  IN /\ ~protocol.operational
     /\ update.phase = "FloorsAdvanced"
     /\ record.status = "UpdateReady"
     /\ record.firmware >= update.firmwareFloor
     /\ record.config >= update.configFloor
     /\ protocol' = [protocol EXCEPT !.operational = TRUE,
                                      !.phase = protocol.resumePhase,
                                      !.volatileKeys = {protocol.activeGeneration}]
     /\ persistence' = [persistence EXCEPT
                          !.slots[target].status = "Active",
                          !.activeSlot = target,
                          !.journalHead = record.journal,
                          !.bootEpoch = record.epoch,
                          !.bootFloor = persistence.hwCounter]
     /\ update' = [update EXCEPT !.phase = "Installed",
                                    !.bootFirmware = record.firmware,
                                    !.bootConfig = record.config,
                                    !.oldImageBootable = FALSE]
     /\ UNCHANGED <<replay, network>>

Crash ==
  /\ protocol.operational
  /\ protocol' = [protocol EXCEPT !.resumePhase = protocol.phase,
                                   !.phase = "Recovering",
                                   !.operational = FALSE,
                                   !.volatileKeys = {}]
  /\ UNCHANGED <<replay, persistence, update, network>>

Restart ==
  LET active == persistence.slots[persistence.activeSlot]
  IN /\ ~protocol.operational
     /\ protocol.phase = "Recovering"
     /\ update.phase # "FloorsAdvanced"
     /\ active.status = "Active"
     /\ active.epoch = persistence.hwCounter
     /\ active.firmware >= update.firmwareFloor
     /\ active.config >= update.configFloor
     /\ protocol' = [protocol EXCEPT !.phase = protocol.resumePhase,
                                      !.operational = TRUE,
                                      !.volatileKeys =
                                        ({protocol.activeGeneration} \cup
                                         (IF protocol.pendingGeneration = NoGeneration
                                          THEN {} ELSE {protocol.pendingGeneration}))
                                        \ protocol.erasedGenerations]
     /\ update' = [update EXCEPT !.bootFirmware = active.firmware,
                                    !.bootConfig = active.config]
     \* The booted epoch and the counter it was checked against are recorded,
     \* so that a boot below the counter is observable (NoBootBelowEpochCounter).
     /\ persistence' = [persistence EXCEPT !.bootEpoch = active.epoch,
                                             !.bootFloor = persistence.hwCounter]
     /\ UNCHANGED <<replay, network>>

RestartRekey ==
  LET target == persistence.slots[OtherSlot(persistence.activeSlot)]
  IN /\ ~protocol.operational
     /\ protocol.phase = "Recovering"
     /\ protocol.resumePhase \in {"CounterAdvanced", "OldKeysErased"}
     /\ target.epoch = persistence.hwCounter
     /\ target.status \in {"RekeyPrepared", "KeysErased"}
     /\ protocol' = [protocol EXCEPT
                       !.phase = protocol.resumePhase,
                       !.operational = TRUE,
                       !.volatileKeys =
                         ({protocol.activeGeneration} \cup
                          {protocol.pendingGeneration}) \
                         protocol.erasedGenerations]
     /\ persistence' = [persistence EXCEPT !.bootEpoch = target.epoch,
                                             !.bootFloor = persistence.hwCounter]
     /\ UNCHANGED <<replay, update, network>>

JoinActions == BeginJoin \/ CompleteJoin \/ (\E n \in Nodes : AdmitNode(n))
RosterActions == \E n \in Nodes : RevokeNode(n)
RekeyResponses == \E n \in Nodes : RecordRekeyResponse(n)
ResolveEpoch == FailEpoch \/ WriteRekeySlot
RekeyInternal == AdvanceCounter \/ EraseOldKeys \/ CommitRekey \/ FinishRekey
InjectActions == \E packet \in WirePackets : InjectPacket(packet)
DuplicateActions == \E packet \in WirePackets : DuplicatePacket(packet)
DropActions == \E packet \in WirePackets : DropPacket(packet)
PrecheckActions == \E packet \in WirePackets : PrecheckPacket(packet)
ReplayActions == \E id \in PacketIds : ReplayAcceptedPacket(id)
ReplayCommitActions == \E id \in PacketIds : CommitAuthenticatedPacket(id)
AuthenticationActions ==
  \E checked \in (Nodes \X Epochs \X Seqs \X BOOLEAN) :
    AuthenticatePacket(checked)
RejectionActions ==
  \E checked \in (Nodes \X Epochs \X Seqs \X BOOLEAN) :
    RejectUnauthenticated(checked)
NetworkActions ==
  InjectActions \/ DuplicateActions \/ DropActions \/ PrecheckActions \/
  ReplayActions \/ ReplayCommitActions \/ AuthenticationActions \/
  RejectionActions
UpdateEnvironment ==
  \/ \E f \in Versions, c \in Versions : StageUpdate(f, c)
  \/ AuthorizeManifest
  \/ ReceiveCompleteImage
UpdateInternal == WriteUpdateSlot \/ AdvanceUpdateFloors \/ ActivateUpdate
RecoveryStep == Restart \/ RestartRekey \/ ActivateUpdate

Next ==
  \/ JoinActions
  \/ RosterActions
  \/ EnableRekey /\ PrepareRekey
  \/ EnableRekey /\ RekeyResponses
  \/ EnableRekey /\ ResolveEpoch
  \/ EnableRekey /\ RekeyInternal
  \/ EnableNetwork /\ NetworkActions
  \/ EnableUpdates /\ UpdateEnvironment
  \/ EnableUpdates /\ UpdateInternal
  \/ EnableCrashes /\ Crash
  \/ EnableCrashes /\ (Restart \/ RestartRekey)

Spec == Init /\ [][Next]_vars
        /\ SF_vars(ResolveEpoch)
        /\ SF_vars(RekeyInternal)
        /\ SF_vars(UpdateInternal)
        /\ SF_vars(RecoveryStep)

(***************************************************************************)
(* Safety invariants                                                       *)
(***************************************************************************)

NoReplayAcceptance == \A id \in PacketIds : replay.acceptCount[id] <= 1

AuthenticatedBeforeReplayCommit == replay.accepted \subseteq replay.authenticated

AtMostOneActiveGeneration ==
  protocol.pendingGeneration = NoGeneration
  \/ protocol.pendingGeneration # protocol.activeGeneration

CounterNeverDecreases ==
  /\ persistence.hwCounter \in persistence.counterHistory
  /\ \A value \in persistence.counterHistory : value <= persistence.hwCounter

NoBootBelowFirmwareFloor ==
  protocol.operational => update.bootFirmware >= update.firmwareFloor

NoBootBelowConfigurationFloor ==
  protocol.operational => update.bootConfig >= update.configFloor

FirmwareFloorNeverDecreases ==
  /\ update.firmwareFloor \in update.firmwareHistory
  /\ \A value \in update.firmwareHistory : value <= update.firmwareFloor

ConfigurationFloorNeverDecreases ==
  /\ update.configFloor \in update.configHistory
  /\ \A value \in update.configHistory : value <= update.configFloor

RecoveredStateMatchesJournalHead ==
  (protocol.operational /\ protocol.phase = "Active") =>
    /\ persistence.slots[persistence.activeSlot].status = "Active"
    /\ persistence.slots[persistence.activeSlot].journal = persistence.journalHead
    /\ persistence.slots[persistence.activeSlot].epoch = protocol.epoch
    /\ persistence.slots[persistence.activeSlot].generation =
         protocol.activeGeneration

CommittedGenerationHasErasedPredecessor ==
  (protocol.epoch > 0 /\ protocol.phase \in {"Active", "RekeyCommitted"}) =>
    protocol.activeGeneration - 1 \in protocol.erasedGenerations

NoAggregateBelowThreshold ==
  protocol.epochStatus = "Committed" => protocol.lastCommitCount >= Threshold

RevokedNodeNeverEntersNewRoster ==
  /\ protocol.roster \cap protocol.revoked = {}
  /\ protocol.pendingRoster \cap protocol.revoked = {}

ReplayWindowConsistent ==
  \A node \in Nodes :
    \A sequence \in replay.bitmap[node] : sequence <= replay.ceiling[node]

AuthorizedCompleteUpdateOnly ==
  update.phase \in {"ImageWritten", "FloorsAdvanced", "Installed"} =>
    update.manifestAuthorized /\ update.imageComplete

DisruptionSafeUpdate == update.oldImageBootable \/ update.phase = "Installed"

\* A node never boots a state whose epoch is below the hardware counter it
\* was checked against. Without the two recorded fields a rollback at boot
\* changes no variable that any other invariant reads.
NoBootBelowEpochCounter == persistence.bootEpoch >= persistence.bootFloor

Safety ==
  /\ TypeOK
  /\ NoReplayAcceptance
  /\ AuthenticatedBeforeReplayCommit
  /\ AtMostOneActiveGeneration
  /\ CounterNeverDecreases
  /\ NoBootBelowFirmwareFloor
  /\ NoBootBelowConfigurationFloor
  /\ FirmwareFloorNeverDecreases
  /\ ConfigurationFloorNeverDecreases
  /\ RecoveredStateMatchesJournalHead
  /\ CommittedGenerationHasErasedPredecessor
  /\ NoAggregateBelowThreshold
  /\ RevokedNodeNeverEntersNewRoster
  /\ ReplayWindowConsistent
  /\ AuthorizedCompleteUpdateOnly
  /\ DisruptionSafeUpdate
  /\ NoBootBelowEpochCounter

NodeSymmetry == Permutations(Nodes)

(***************************************************************************)
(* Liveness properties, under the strong progress fairness in Spec.        *)
(***************************************************************************)

EpochEventuallySettles ==
  (protocol.epochStatus = "Pending") ~>
    (protocol.epochStatus \in {"Committed", "Failed"})

ValidRekeyEventuallyCommits ==
  (protocol.epochStatus = "Pending" /\
   protocol.phase \in {"SlotWritten", "CounterAdvanced", "OldKeysErased",
                       "RekeyCommitted"}) ~>
    (protocol.epochStatus = "Committed")

RecoveryEventuallyCompletes == (~protocol.operational) ~> protocol.operational

AuthorizedUpdateEventuallyInstalls ==
  (update.phase = "Authorized" /\ update.imageComplete) ~>
    (update.phase = "Installed")

=============================================================================
