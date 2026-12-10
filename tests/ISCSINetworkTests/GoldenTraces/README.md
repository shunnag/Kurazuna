# Golden wire traces

These files record, for each traced test case, what crossed the fake transports of the
fake-target suites: every PDU the session sent and every PDU the fake target queued, normalised
so that the same code gives the same file on every run. They were recorded before stage S3a
built the session task core, so that S3a can be checked against them: any difference outside
the intended changes (§10.2 (i)–(x)) is a defect.

The recording and comparison live in `../GoldenTrace.swift`.

The ordering-barrier tests were recorded under an earlier suite name and moved to
SessionMutationBarrierTests.swift with their files (`SessionMutationBarrierTests/`); only the
suite name in each file's `test` field changed.

## What is traced

In the suites below, every `@Test` that builds one of these fakes carries the `.goldenTrace` trait:

| Suite (source file) | Fake transport |
|---|---|
| SessionMutationBarrierTests, SessionRecoveryTests, TrueFourKnWriteAdmissionTests | `RecoveryBacking` / `RecoveryConnection` (RecoveryTestSupport.swift) |
| RemoteDiskRetryTests | `ScriptedTransport` (SessionTests.swift) |
| RemoteDiskSplitWriteTests | `SplitWriteTarget` |
| WriteBurstStatusTests | `WriteBurstTransport` |
| ReceiveAndSendUnitTests | `ChunkTarget` |

Five tests in these files build no fake transport and have no trait:
`onlyAReadIsSentAgainAfterALogicalUnitFailure`, `aFlushSentWhileAWriteIsInFlightDoesNotCoverIt`,
`aFlushInALaterEpochCoversOnlyWhatWasSentAgainInIt`,
`anUnsupersededGenerationOfAnEarlierEpochHoldsTheDiskDirty` and
`generationsBeyondTheLimitLeaveTheDiskDirtyForGood`.

Tests in other files that build these fakes without the trait are not compared with a file.
One of them belongs to the session work of §10.2:
`aMutationAnsweredJustBeforeItsConnectionDropsEndsWithItsStatus` (ReceiverLivenessTests.swift)
builds a `RecoveryBacking` through `RecoveryFixture`. It was added with §10.2 (xi), after these
files were recorded, so there is no earlier trace to compare it with; it pins the new
connection's wire itself (no ordering barrier, no resend), and the first connection's wire (the
command, its status and the drop) is not pinned.

The trait runs each test case with a recorder in a task-local value. A fake made while the case
runs keeps that recorder, so the connections a `RecoveryBacking` makes later, from the recovery
task or the connector, record into the same trace. When the case's body returns or throws, the
trace is sealed: anything after that is not part of it. The trace is then compared with its file,
even when the body failed. A traced case that records no event at all fails, so a fake that lost
its tap cannot pass silently. The tap adds no waits; the suites' wall time is unchanged (about
2 s for the ISCSINetworkTests target on an M4 Max).

## Running

| Command | Effect |
|---|---|
| `swift test` / `make test` | Compares every traced case with its file; a difference fails the case with a line diff (`-` golden, `+` recorded). |
| `KURAZUNA_RECORD_GOLDEN=1 swift test --filter ISCSINetworkTests` | Rewrites the files of all traced cases that are not excluded (and removes files of excluded ones). Review the result with `git diff` before committing. |
| `KURAZUNA_RECORD_GOLDEN=all KURAZUNA_GOLDEN_DIR=/path swift test --filter ISCSINetworkTests` | Also writes the excluded cases; used with a scratch directory to check how stable traces are across runs. |

`KURAZUNA_GOLDEN_DIR` replaces this directory for recording and comparing. Files of tests that
are renamed or removed are not deleted automatically.

## File format

`<Suite>/<test>[<arguments>].json`: the suite is the source file, the test is the function
name, the arguments are Swift Testing's descriptions of the case's arguments (spaces removed,
`:` written `=`, other characters outside `[A-Za-z0-9.,_+=()-]` written `_`). The JSON holds
the full test name, the arguments, and one entry per connection: `target` is the order in which
the case made its fakes (0 first), `connection` the fake's own connection number (a
`RecoveryBacking` numbers them in the order it makes them; the other fakes are one connection
each). `events` lists the connection's events in order, one line each:

- `> ` a PDU the initiator sent; `>+` one that went out in the same `transport.send` as the
  frame before it (a send unit); `>!` one sent to a connection that was already closed, which
  the target never took.
- `< ` a PDU the fake target produced, recorded when the fake queued it, not when the initiator
  read it. For `ScriptedTransport` that is when the initiator's sends released the scripted
  response (its write-count gates).
- `# ` a marker: `connect`, `connect refused`, `drop` (the target ended the connection),
  `close` (the initiator closed it), `reset` (the initiator reset it), `receive timeout`,
  `send fails: ...` (a scripted send failure of a Login request).

Fields, by PDU:

- SCSI-Command: `I`, `F`, `R`, `W`, `attr` (task attribute), `lun`, `itt`, `edtl`
  (expected data transfer length), `cmdSN`, `expStatSN`, `cdb` (the 16 CDB bytes), `dsl`
  (data segment length), `hash` of immediate data.
- Data-Out: `F`, `lun`, `itt`, `ttt`, `expStatSN`, `dataSN`, `offset` (buffer offset),
  `dsl`, `hash`.
- Login: `I`, `T`, `C`, `csg`, `nsg`, `tsih`, `cid`, `itt`, `cmdSN`, `expStatSN`, `dsl`,
  `keys` (key names in order); Logout: `I`, `reason`, `cid`, `itt`, `cmdSN`, `expStatSN`;
  NOP-Out: `I`, `lun`, `itt`, `ttt`, `cmdSN`, `expStatSN`, `dsl`; Text and Task Management
  likewise.
- SCSI-Response: `o`, `u`, `O`, `U`, `response`, `status`, `itt`, `residual` (when O or
  U), `bidiResidual` (when o or u), `dsl`, `sense` (response code / sense key / ASC / ASCQ, hexadecimal).
- Data-In: `F`, `A`, `O`, `U`, `S`, `status` (when S), `lun`, `itt`, `dataSN`, `offset`,
  `dsl`, `residual` (when O or U).
- R2T: `lun`, `itt`, `ttt`, `r2tSN`, `offset`, `length` (desired data transfer length).
- Login-Response: `T`, `C`, `csg`, `nsg`, `itt`, `status` (class/detail), `dsl`, `keys`;
  Logout-Response: `response`, `itt`; NOP-In: `lun`, `itt`, `ttt`, `dsl`; Async: `event`,
  `vcode`, `parameters`, `lun`, `dsl`; Reject: `reason`, `rejected` (opcode).
- `cut=present/whole` when the bytes ended inside the frame (a fake that delivers half a PDU).

## Normalisation rules

1. Initiator task tags (and a Task Management RTT) are named `t0`, `t1`, ... in the order they
   first appear on the connection, in either direction; target transfer tags `x0`, `x1`, ... the
   same way. `0xFFFFFFFF` is `-`.
2. `cmdSN` (and `refCmdSN`) are relative to the first CmdSN the initiator sent on the
   connection, `expStatSN` to the first ExpStatSN it sent there, written as signed offsets.
3. Not recorded: payload bytes (a 64-bit prefix of the SHA-256 of the data segment of a
   SCSI-Command or Data-Out instead), login and text key values (names only), ISID, the target's
   TSIH, StatSN, ExpCmdSN and MaxCmdSN, the target transfer tag of Data-In, Logout-Response
   times, padding and digests (frames are parsed with the digests in force).
4. Consecutive Data-Out (or Data-In) frames of one sequence are folded into one line when
   everything a line shows about them follows from the first: same task, transfer tag, LUN and
   (Data-Out) ExpStatSN, DataSN one higher and the offset contiguous, and every frame but the
   last with no flags and the length of the first. The line shows `xN` frames, the DataSN and
   offset ranges, `dsl` of the first, `lastDsl`, the flags of the last frame, and for Data-Out
   `sends` (frames per `transport.send` within the run, `N*k` being k sends of N frames) and
   `hash` over the frames' hashes in order. Folding loses no recorded field.
5. Heartbeats: NOP-Out and NOP-In are recorded in place like any PDU. They are deterministic
   here (the sessions either run on a manual clock or end well within the 10 s heartbeat
   interval). They are not filtered: an answered heartbeat moves the fake's StatSN, so a case
   whose heartbeats varied would vary anyway; such a case is excluded instead.
6. Events after the case's body returned are dropped.

## Excluded cases

A case is excluded, not normalised, when its trace was not the same on every run. Excluded
cases have no file and are not compared (a leftover file of an excluded case fails the case);
the list and reasons are `GoldenTraceStore.exclusions`:

| Case | Reason |
|---|---|
| SessionMutationBarrierTests/aBarrierSentAfterTheWindowEndedWaitsAWholeWindowOfItsOwn | (a) |
| SessionRecoveryTests/aBlockedReadFailsAfterItsWindowAndRecoveryContinues | (a) |
| SessionRecoveryTests/aBlockedWriteOrFlushFailsAfterItsWindowAndLatchesTheDisk[42] | (a) |
| SessionRecoveryTests/aBlockedWriteOrFlushFailsAfterItsWindowAndLatchesTheDisk[53] | (a) |
| SessionRecoveryTests/aPartialWriteWhoseReadExpiresLatchesTheDisk | (a) |
| SessionRecoveryTests/aWriteAfterTheOutagesWindowExpiredLatchesTheDiskAtOnce | (a) |
| SessionRecoveryTests/cancellingBeforeWriteAdmissionKeepsTheDiskClean | (a) |
| SessionRecoveryTests/queuedReadsShareTheirOutagesWindow | (a) |
| ReceiveAndSendUnitTests/aDeadlineExpiresWhileAReceiveWaitsForTheRestOfAFrame | (b) |
| SessionMutationBarrierTests/aLoginIsAnsweredOnlyByItsFinalResponse[.silent] | (c) |
| SessionMutationBarrierTests/aLoginIsAnsweredOnlyByItsFinalResponse[.atFinalStage(…Login.silent)] | (c) |
| TrueFourKnWriteAdmissionTests/aSessionLostBetweenTheWRITEsOfOnePinnedWriteIsRedoneCleanly | (d) |
| SessionMutationBarrierTests/anOutageWithoutAnUnansweredMutationSendsNoBarrier[.idle,4096] | (e) |

(a) The recovery task's login attempts against a refusing target race the test: how many
connections are refused, or whether a last connection was made (refused, or not yet used) before
the case ended, varies. The rest of these traces was the same in every run.
(b) The test advances the manual clock once the command's deadline sleeper exists and the
target is drained, which can be before the READ is sent; then the READ never goes out (the
test passes either way).
(c) The login's 300 ms deadline runs in real time; under load it can end before the first, or
the second, Login request goes out.
(d) Under load the session may end before it takes the CHECK CONDITION that the target sent in
one segment with its logout request; the WRITE is then unanswered and recovery sends the
ORDERED barrier before the guard's reads (seen 2 times in 27 runs beside a full build).
(e) Differed once in 180 comparing runs while a full build of the package ran beside them; the
difference was not captured and did not recur in about 200 later runs, 64 of them beside a
full build.

How the set was found (2026-12-04, M4 Max, macOS 27.3, Swift 6.4.2), all with every traced case
compared unless noted:

- 220 recording runs (`KURAZUNA_RECORD_GOLDEN=all`): 150 of `swift test --filter
  ISCSINetworkTests`, 30 of the whole `swift test`, 20 rounds of two filtered runs at once.
  Cases (a) and (b) varied; every other case gave byte-identical files.
- 180 comparing runs against the recorded files (100 filtered, 20 whole, 20 rounds of two),
  partly while a scratch copy of the package was built: one difference, case (e).
- 64 recording runs while a scratch copy of the package was rebuilt from clean beside them
  (27 single, 37 in pairs): cases (c) and (d).
- Further runs checking single cases: 54 for (a), 75 for (e).

A rarer race is still possible, above all on a loaded machine. A case that fails only now and
then, with a difference that follows from timing rather than from a code change, belongs in this
list with its reason.
