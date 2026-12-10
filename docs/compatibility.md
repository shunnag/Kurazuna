# Compatibility and known issues

Kurazuna uses FSKit to expose a LUN as a fixed-length disk image. macOS attaches that image and mounts its partitions using its own file-system drivers. One host must have exclusive access to a writable disk.

## Beta 3 (build 380)

Beta 3 requires macOS 27.3 or later on a Mac with Apple silicon and can’t be used on earlier versions of macOS. Until the final release of macOS 27.3 is available, use the macOS 27.3 Release Candidate. If you can’t update macOS, keep using [beta 2](https://github.com/shunnag/Kurazuna/releases/tag/v1.0-beta.2) (macOS 27.2.1 or later), which remains available to download from its release page. Create new disks on the server with 512-byte logical sectors. Kurazuna can write to a disk with 4K sectors only when the disk uses a GUID partition map and every volume is APFS or ExFAT. A disk that also has an EFI system partition can be written to; the EFI system partition isn’t mounted. Other disks with 4K sectors can be connected only read-only (choose Connect Read-Only from the Connect menu). On APFS and ExFAT disks with 4K sectors, an app learns that a save failed because the server refused the write only when the app asks for a full sync (`F_FULLFSYNC`). On disks with 4K sectors, if Kurazuna’s file system extension ends, later writes and syncs continue to report success while nothing is saved to the server. In beta 3, erasing, partitioning or initializing a disk with 4K sectors through Kurazuna isn’t supported.

See [Kurazuna 1.0 beta 3 known limitations and recommendations](known-limitations-beta3.md) for the limitations and recommendations of beta 3 and for what to do when Kurazuna stops writing to a disk. The behavior on that page was checked only with tgt and LIO, two iSCSI targets for Linux. Testing used pre-release builds and the beta 2 release build, on macOS 27.2.1, macOS 27.3 beta 2 and the macOS 27.3 Release Candidate. Some conditions were checked only with pre-release builds, on only one of the macOS versions or with only one of the targets. The beta 3 release build itself was tested with LIO on a virtual machine running the macOS 27.3 Release Candidate, with one run per condition. These tests covered reading and writing APFS disks with 512-byte sectors and APFS and ExFAT disks with 4K sectors, recovery from a disconnection of about 5 seconds while saving to APFS disks with 512-byte and 4K sectors, a write refused by the server on an APFS disk with 512-byte sectors, updating from beta 1 and beta 2 with Check for Updates…, and, on macOS 27.2.1, that the beta 3 app doesn’t open and that beta 2’s Check for Updates… doesn’t install it. The limitations on that page weren’t checked again with this build. The behavior on that page hasn’t been checked on the final release of macOS 27.3, or with commercial NAS devices, Windows Server or other iSCSI targets.

## Beta 2 (build 360)

Beta 2 requires macOS 27.2.1 or later on a Mac with Apple silicon. Kurazuna can write to a disk with 4K sectors only when the disk uses a GUID partition map and every volume is APFS or ExFAT. A disk that also has an EFI system partition can be written to; the EFI system partition isn’t mounted. Other disks with 4K sectors can be connected only read-only (choose Connect Read-Only from the Connect menu). On APFS and ExFAT disks with 4K sectors, writing to a file and an ordinary sync (`fsync`) can appear to succeed even when the server refuses the write. An app learns that the save failed only when it asks for a full sync to the disk (`F_FULLFSYNC`). In beta 2, erasing, partitioning or initializing a disk with 4K sectors through Kurazuna isn’t supported.

See [Kurazuna 1.0 beta 2 known limitations and recommendations](known-limitations-beta2.md) for the limitations and recommendations of beta 2 and for what to do when Kurazuna stops writing to a disk. The behavior on that page was checked only with tgt and LIO, two iSCSI targets for Linux, on macOS 27.2.1 and macOS 27.3 beta 2, with one run per condition. Testing used pre-release builds, and the final checks used the beta 2 release build itself. Some conditions were checked only with pre-release builds, on only one of the macOS versions or with only one of the targets. The behavior on that page hasn’t been checked with commercial NAS devices, Windows Server or other iSCSI targets.

## Beta 1 (build 203)

We used Sparkle’s update client to install the signed ZIP over an isolated prior-version test app. After the update, the host app, FSKit extension and Sparkle framework matched the notarized distribution. We installed the updated app in the normal location and used its extension to connect an APFS disk with CHAP, write and flush data, eject it normally, and recover the written file and marker from a target snapshot. Build 202 predates the updater and requires a one-time manual replacement.

## Original beta 1 (build 202)

On an Apple silicon Mac running macOS 27.3 beta (26C5047e), we installed the Developer ID–signed and notarized app from the distribution ZIP. The installed FSKit extension mounted an APFS disk through a CHAP-authenticated connection. We wrote and flushed data, ejected the disk, and verified the contents against the target’s storage.

On a separate Debian Linux LIO target, the same extension passed four APFS tests. Each test checked the final contents against a snapshot of the target.

| Interruption | Result in this run |
| --- | --- |
| Five seconds of packet loss during I/O | The TCP connection survived and the disk completed its writes. |
| Five minutes of packet loss while idle | The disk reconnected about 16 seconds after traffic resumed. Reads, writes and a normal eject succeeded. |
| Three TCP resets during writes with mutual CHAP | Both peers authenticated on each new connection. All three interrupted 24 MiB files matched their expected contents. |
| Server’s mutual CHAP secret changed during an outage | Kurazuna refused the server’s new proof and stopped writes. Confirmed Force Eject released the disk. Previously synchronized data matched the snapshot. |

On a second Linux target implementation, TGT 1.0.85, build 202 passed 18 mounts and normal ejections: six each for APFS, ExFAT and Mac OS Extended (Journaled). Each format was tested both read-only and read/write with 512-byte logical blocks (with and without CHAP) and with 4096-byte logical blocks using a 512-byte-unit partition layout. The target snapshots preserved the read-only images and the data written by the app.

## Earlier development builds

| Target | Observed behavior before the first beta |
| --- | --- |
| Linux LIO and TGT | The development build mounted APFS, ExFAT, and journaled HFS+ read-only and read/write. Native 4Kn GPT disks mounted read-only and rejected a read/write connection. A development-signed Release build passed the LIO/TGT connection checks. |
| Windows Server 2025 x86-64 evaluation, iSCSI Target Server | The signed probe exercised the product extension for reads, writes, synchronization, reconnection, verification against stored data, and ejection. The ordinary graphical app was not tested against this target. |
| Windows Server ARM Insider Preview and FreeBSD CTL | Results from protocol tests apply to those targets and builds only. A mounted file-system test on those configurations is pending. |

When the network disappears, Kurazuna tries to log in again and checks the identity, capacity, block size, and write protection of the responding disk. A disk whose write or synchronization cannot complete stops accepting writes. A normal ejection may fail for a stopped, writable disk. Confirm **Force Eject** to release it.

During a five-minute outage test, an earlier development build showed Connected and then returned a write error. The disk required Force Eject. Other runs recovered successfully. The cause of this observation remains open.

Tests with disposable virtual targets do not cover physical NAS firmware, loss of power to a target or Mac, or days of continuous I/O.
