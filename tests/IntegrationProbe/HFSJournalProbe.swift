import Foundation
import ISCSICore
import ISCSINetwork

/// Apply a bounded data-fork exchange to a nonce-marked loopback HFS+ fixture.
enum HFSJournalProbe {
    private struct Block {
        let offset: Int64
        let data: Data
    }

    private struct Phase {
        let name: String
        let blocks: [Block]
    }

    private struct Plan: Decodable {
        let fixture: UUID
        let portal: String
        let diskGUIDBytes: Data
        let partitionGUIDBytes: Data
        let directory: [String]
        let source: String
        let destination: String
        let patchOffset: UInt64
        let patch: Data
        let modified: UInt32
    }

    static func run(planURL: URL) async throws {
        let plan = try JSONDecoder().decode(Plan.self, from: Data(contentsOf: planURL))
        let portal = try Portal(plan.portal)
        let blockSize = 4096
        let capacityBytes: Int64 = 512 << 20
        guard portal.host == "127.0.0.1", portal.port >= 1024, plan.diskGUIDBytes.count == 16,
            plan.partitionGUIDBytes.count == 16, plan.source != plan.destination,
            !plan.directory.isEmpty, !plan.patch.isEmpty, plan.patch.count <= 32768
        else { throw ProtocolError.malformed("unverified journal test plan") }
        let nonce = plan.fixture.uuidString.lowercased()
        let configuration = try LoginConfiguration(
            initiatorName: "iqn.2026-10.dev.soba:journal-client-" + nonce,
            targetName: "iqn.2026-10.dev.soba:journal-target-" + nonce)
        let session = try await SessionConnector.connect(
            portal: portal, configuration: configuration
        ).session
        do {
            let lun = try LogicalUnit(0)
            let reported = try await DiskProbe.diskInformation(session: session, lun: lun)
            guard reported.capacity.blockSize == 4096,
                reported.capacity.byteCount == UInt64(capacityBytes),
                reported.isWriteProtected != true
            else { throw ProtocolError.malformed("wrong journal target geometry") }
            let disk = RemoteDisk(
                session: session, lun: lun, capacity: reported.capacity, readOnly: false,
                maximumTransferBlocks: 1)
            for position in [Int64(blockSize), capacityBytes - Int64(blockSize)] {
                let gpt = try await disk.read(offset: position, length: blockSize)
                guard gpt.prefix(8) == Data("EFI PART".utf8), gpt[56..<72] == plan.diskGUIDBytes
                else { throw ProtocolError.malformed("wrong journal target GPT") }
            }
            let (start, size) = try await partition(plan, disk: disk, capacity: capacityBytes)
            let phases = try await journalPhases(plan, disk: disk, start: start, size: size)
            var completed: [String] = []
            var operation = ""
            var report: [String: Any] = [:]
            do {
                for phase in phases {
                    operation = phase.name + ".write"
                    for block in phase.blocks {
                        try await disk.write(offset: block.offset, data: block.data)
                    }
                    operation = phase.name + ".synchronize"
                    try await disk.synchronizeAtTarget()
                    completed.append(phase.name)
                }
            } catch {
                report["failedOperation"] = operation
                report["error"] = String(describing: error)
                if case ProtocolError.scsiFailure(let status, let sense) = error {
                    report["scsiStatus"] = status
                    report["sense"] = sense.base64EncodedString()
                }
                guard await disk.connectionState() == .interrupted,
                    let first = phases.first?.blocks.first
                else {
                    throw ProtocolError.malformed(
                        "disk still accepts mutations after journal failure")
                }
                var retryErrors: [String] = []
                do { try await disk.write(offset: first.offset, data: first.data) } catch {
                    retryErrors.append(String(describing: error))
                }
                do { try await disk.synchronizeAtTarget() } catch {
                    retryErrors.append(String(describing: error))
                }
                guard retryErrors.count == 2 else {
                    throw ProtocolError.malformed("journal failure did not stop later mutations")
                }
                report["retryErrors"] = retryErrors
            }
            report["completed"] = completed
            report["logoutAcknowledged"] = await session.closeGracefully()
            try JSONSerialization.data(withJSONObject: report, options: [.sortedKeys]).write(
                to: planURL.deletingLastPathComponent().appending(path: "initiator.json"),
                options: .withoutOverwriting)
        } catch {
            await session.close()
            throw error
        }
    }

    private static func partition(_ plan: Plan, disk: RemoteDisk, capacity: Int64) async throws
        -> (Int64, UInt64)
    {
        let prefix = try await disk.read(offset: 0, length: DiskImageGeometry.prefixByteCount)
        let map = try await DiskImageGeometry.inspectDevice(
            prefix: prefix, byteCount: UInt64(capacity), sourceBlockSize: 4096
        ) { offset, length in try await disk.read(offset: Int64(offset), length: length) }
        let gpt = Array(prefix.dropFirst(4096).prefix(4096))
        guard map.blockSize == 4096, !map.requiresReadOnly, gpt.count == 4096,
            gpt.uint32(at: 84).byteSwapped == 128
        else { throw ProtocolError.malformed("unverified fixture partition map") }
        let table = gpt.uint64(at: 72).byteSwapped
        let count = Int(gpt.uint32(at: 80).byteSwapped)
        guard count > 0, count <= 128, table >= 2, table < UInt64(capacity) / 4096,
            UInt64(count * 128) <= UInt64(capacity) - table * 4096
        else { throw ProtocolError.malformed("unexpected fixture GPT entries") }
        let entries = Array(try await disk.read(offset: Int64(table * 4096), length: count * 128))
        guard entries.count == count * 128 else { throw ProtocolError.malformed("short GPT table") }
        let matches = stride(from: 0, to: entries.count, by: 128).filter {
            entries[($0 + 16)..<($0 + 32)].elementsEqual(plan.partitionGUIDBytes)
        }
        let hfsType: [UInt8] = [
            0, 0x53, 0x46, 0x48, 0, 0, 0xaa, 0x11,
            0xaa, 0x11, 0, 0x30, 0x65, 0x43, 0xec, 0xac,
        ]
        guard matches.count == 1, let i = matches.first,
            entries[i..<i + 16].elementsEqual(hfsType)
        else { throw ProtocolError.malformed("unexpected fixture partition identity") }
        let first = entries.uint64(at: i + 32).byteSwapped
        let last = entries.uint64(at: i + 40).byteSwapped
        guard first >= 6, last >= first, last < UInt64(capacity) / 4096 - 5 else {
            throw ProtocolError.malformed("invalid HFS+ partition bounds")
        }
        return (Int64(first * 4096), (last - first + 1) * 4096)
    }

    private static func journalPhases(_ plan: Plan, disk: RemoteDisk, start: Int64, size: UInt64)
        async throws -> [Phase]
    {
        func read(_ offset: UInt64) async throws -> Data {
            guard size >= 4096, offset % 4096 == 0, offset <= size - 4096 else {
                throw ProtocolError.malformed("outside marked HFS+ fixture")
            }
            let data = try await disk.read(offset: start + Int64(offset), length: 4096)
            guard data.count == 4096 else { throw ProtocolError.malformed("short fixture read") }
            return data
        }
        let sector = try await read(0)
        let volume = Array(sector)
        let attributes = volume.uint32(at: 1028)
        let writes = volume.uint32(at: 1092)
        guard volume.uint32(at: 1032) == 0x4846_534a, attributes & 0x2100 == 0x2100,
            writes < UInt32.max
        else { throw ProtocolError.malformed("expected clean journaled 4Kn HFS+") }
        let catalog = try await HFSPlusCatalog(volumeSector: sector, volumeBytes: size, read: read)
        let marker = try await catalog.file(at: ["FSKit-validation.txt"], read: read)
        let nonce = plan.fixture.uuidString.lowercased()
        let identity = Data("FSKit validation \(nonce)\n".utf8)
        guard marker.fork.length == UInt64(identity.count),
            try await read(marker.fork.sectorOffset(containing: 0)).starts(with: identity)
        else { throw ProtocolError.malformed("wrong HFS+ volume marker") }
        let source = try await catalog.file(at: plan.directory + [plan.source], read: read)
        let destination = try await catalog.file(
            at: plan.directory + [plan.destination], read: read)
        guard source.fork.length == 32768, destination.fork.length == 65573,
            plan.patchOffset <= source.fork.length,
            UInt64(plan.patch.count) <= source.fork.length - plan.patchOffset
        else { throw ProtocolError.malformed("unexpected staging files or patch bounds") }

        let total = volume.uint32(at: 1068)
        let infoBlock = volume.uint32(at: 1036)
        guard infoBlock > 0, infoBlock < total else {
            throw ProtocolError.malformed("journal info block")
        }
        let info = Array(try await read(UInt64(infoBlock) * 4096))
        guard info.uint32(at: 0) == 1 else {
            throw ProtocolError.unsupported("requires initialized internal HFS+ journal")
        }
        let journalOffset = info.uint64(at: 36)
        let journalBytes = info.uint64(at: 44)
        guard journalOffset % 4096 == 0, journalBytes > 0, journalBytes % 4096 == 0,
            journalOffset <= UInt64(total) * 4096,
            journalBytes <= UInt64(total) * 4096 - journalOffset
        else { throw ProtocolError.malformed("journal outside HFS+ allocation area") }
        var extents = [
            UInt32(0)..<1, (total - 1)..<total, infoBlock..<(infoBlock + 1),
            UInt32(journalOffset / 4096)..<UInt32((journalOffset + journalBytes) / 4096),
        ]
        for offset in stride(from: 112, through: 432, by: 80) {
            let i = 1024 + offset
            let fork = try HFSPlusCatalog.Fork(
                descriptor: Array(volume[i..<i + 80]), volumeBlocks: total)
            extents += fork.extents
        }
        extents += marker.fork.extents + source.fork.extents + destination.fork.extents
        extents.sort { $0.lowerBound < $1.lowerBound }
        guard zip(extents, extents.dropFirst()).allSatisfy({ !$0.overlaps($1) }) else {
            throw ProtocolError.malformed("overlapping HFS+ fixture allocations")
        }

        var stage: [Block] = []
        let patchEnd = plan.patchOffset + UInt64(plan.patch.count)
        for (file, expected) in [(source, UInt8(0x6e)), (destination, UInt8(0x6f))] {
            for pos in stride(from: 0, to: Int(file.fork.length), by: 4096) {
                let byte = UInt64(pos)
                let physical = try file.fork.sectorOffset(containing: byte)
                let old = try await read(physical)
                let valid = min(4096, Int(file.fork.length) - pos)
                guard old.prefix(valid).allSatisfy({ $0 == expected }) else {
                    throw ProtocolError.malformed("unexpected fixture file contents")
                }
                let low = max(byte, plan.patchOffset)
                let high = min(byte + UInt64(valid), patchEnd)
                if file.id == source.id && low < high {
                    var new = old
                    new.replaceSubrange(
                        Int(low - byte)..<Int(high - byte),
                        with: plan.patch[Int(low - plan.patchOffset)..<Int(high - plan.patchOffset)]
                    )
                    if new != old {
                        stage.append(Block(offset: start + Int64(physical), data: new))
                    }
                }
            }
        }
        let homes = try HFSPlusCatalog.exchangedSectors(
            source, destination, modified: plan.modified)
        let journal = try await HFSPlusJournalTransaction.prepare(
            volumeBytes: size, journalOffset: journalOffset, journalBytes: journalBytes,
            homes: homes,
            readSector: read)
        var clean = volume
        clean.put(writes + 1, at: 1092)
        clean.put(plan.modified, at: 1044)
        var dirty = clean
        dirty.put(attributes & ~0x100, at: 1028)
        func blocks(_ sector: HFSPlusJournalTransaction.Sector) -> [Block] {
            stride(from: 0, to: sector.data.count, by: 4096).map { position in
                Block(
                    offset: start + Int64(sector.offset) + Int64(position),
                    data: sector.data.subdata(in: position..<position + 4096))
            }
        }
        return [
            Phase(name: "begin", blocks: [Block(offset: start, data: Data(dirty))]),
            Phase(name: "stage", blocks: stage),
            Phase(name: "body", blocks: journal.bodyWrites.flatMap(blocks)),
            Phase(name: "publish", blocks: blocks(journal.publication)),
            Phase(name: "home", blocks: homes.flatMap(blocks)),
            Phase(name: "drain", blocks: blocks(journal.checkpoint)),
            Phase(name: "finish", blocks: [Block(offset: start, data: Data(clean))]),
        ]
    }
}
