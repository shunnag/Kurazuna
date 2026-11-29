import FSKit
import ISCSIFSBridge

@main
struct ISCSIFSExtension: UnaryFileSystemExtension {
    #if KURAZUNA_SCOPE_TRIAL
        let fileSystem = ScopeTrialFileSystem()
    #else
        let fileSystem = ISCSIFileSystem()
    #endif
}
