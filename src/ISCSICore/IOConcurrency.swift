import Foundation

/// How many SCSI tasks one session may have outstanding, and how a disk call is cut into
/// commands. It is not a login key: every session built from a `LoginConfiguration` carries
/// it. Public builds use `serial`: one task at a time and commands of at most 1 MiB, as
/// before.
public struct IOConcurrency: Sendable, Equatable {
    /// The most tasks one session may hold (I16).
    public static let maximumTasks = 8

    /// READ tasks a session may hold at once.
    public let readTasks: Int
    /// WRITE tasks of one batch a session may hold at once.
    public let writeTasks: Int
    /// The largest READ a disk call is cut into.
    public let splitRead: Int
    /// The largest WRITE a disk call is cut into.
    public let splitWrite: Int
    /// The smallest command a call is cut into when it is spread over several tasks.
    public let minimumSplit: Int

    /// One task at a time, 1 MiB commands: the behaviour before pipelining.
    public static let serial = IOConcurrency(
        unchecked: 1, writeTasks: 1, splitRead: 1_048_576, splitWrite: 1_048_576,
        minimumSplit: 262_144)

    public init(
        readTasks: Int, writeTasks: Int, splitRead: Int = 1_048_576,
        splitWrite: Int = 1_048_576, minimumSplit: Int = 262_144
    ) throws {
        guard (1...Self.maximumTasks).contains(readTasks),
            (1...Self.maximumTasks).contains(writeTasks), minimumSplit > 0,
            splitRead >= minimumSplit, splitWrite >= minimumSplit
        else { throw ProtocolError.malformed("I/O concurrency") }
        self.init(
            unchecked: readTasks, writeTasks: writeTasks, splitRead: splitRead,
            splitWrite: splitWrite, minimumSplit: minimumSplit)
    }

    private init(
        unchecked readTasks: Int, writeTasks: Int, splitRead: Int, splitWrite: Int,
        minimumSplit: Int
    ) {
        self.readTasks = readTasks
        self.writeTasks = writeTasks
        self.splitRead = splitRead
        self.splitWrite = splitWrite
        self.minimumSplit = minimumSplit
    }
}
