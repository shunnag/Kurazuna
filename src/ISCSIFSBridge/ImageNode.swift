import FSKit
import Foundation
import Synchronization

enum ImageNode: Hashable, Sendable {
    case root, raw, source
    var directory: Bool { self == .root }
}

final class ImageItem: FSItem, @unchecked Sendable {
    let owner: UUID
    let node: ImageNode
    let reclaimedAfterReplacement = Atomic(false)
    var directory: Bool { node.directory }

    init(owner: UUID, node: ImageNode) {
        self.owner = owner
        self.node = node
        super.init()
    }
}
