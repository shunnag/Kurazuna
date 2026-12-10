#!/usr/bin/env python3
"""Configure only the new TGT VM owned by scripts/test-lio.py --target tgt.

Calls the installed command-line tools; no TGT implementation is copied or linked.
CHAP values are public, disposable test fixtures.
"""

import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid

from digest_policy import configure_target, parse_policy, verify_target
import geometry_fixture


# setup-fault-4kn and setup-high-4kn belong to the private harnesses, which stage their modules
# beside this script. The public tree has neither storage_fault nor high_capacity_fixture; its
# operations need neither.
def guest_module(name, action):
    """The module `name`, which only the private harnesses stage beside this script. Without it,
    `action` stops here with one line naming the module, before anything on disk changes."""
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError as error:
        if error.name != name:
            raise
        sys.exit(f"configure.py: {action} needs the module {name}, which only the private harnesses provide")


def unmount_fault_fs(base):
    """Unmounts the private fault fixture's filesystem with storage_fault. Without that module the
    same guarded unmount runs here, so that removing the export still completes."""
    try:
        storage_fault = importlib.import_module("storage_fault")
    except ModuleNotFoundError as error:
        if error.name != "storage_fault":
            raise
    else:
        storage_fault.unmount(base)
        return
    mountpoint = base / "fault-fs"
    source = subprocess.check_output(["findmnt", "-n", "-M", mountpoint, "-o", "SOURCE"], text=True).strip()
    assert source == "kurazuna-storage-fault", "fault-fs is not the fault fixture's filesystem"
    subprocess.run(["umount", "--", mountpoint], check=True)
    mountpoint.rmdir()


def sync_entry(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def boot_id():
    return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


def daemon_running():
    result = subprocess.run(["pgrep", "-x", "tgtd"], stdout=subprocess.DEVNULL)
    assert result.returncode in (0, 1)
    return result.returncode == 0


def remove_closed_socket(path):
    """An exited tgtd can leave its private filesystem socket on this VM."""
    deadline = time.monotonic() + 10
    while True:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        assert stat.S_ISSOCK(info.st_mode) and info.st_uid == 0
        live = [line.split(maxsplit=7) for line in Path("/proc/net/unix").read_text().splitlines()]
        if not any(len(fields) == 8 and fields[7] == str(path) for fields in live):
            path.unlink(missing_ok=True)
            return
        assert time.monotonic() < deadline, "TGT private control socket remains active"
        time.sleep(0.05)


def media_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    action, name, nonce, *options = sys.argv[1:]
    assert os.geteuid() == 0
    assert re.fullmatch(r"iscsi-fskit-tgt-[0-9a-f]{12}", name)
    assert str(uuid.UUID(nonce)) == nonce
    # Checked before anything on disk changes, so that a refused operation leaves nothing behind.
    if action == "setup-fault-4kn":
        storage_fault = guest_module("storage_fault", action)
    elif action == "setup-high-4kn":
        high_capacity_fixture = guest_module("high_capacity_fixture", action)
    base = Path("/var/tmp") / name
    staging = Path("/tmp") / name
    assert staging.is_dir() and not staging.is_symlink()
    removable = action == "setup-removable-4kn"
    named = removable or action in ("setup-named-4kn", "setup-named-geometry", "setup-fault-4kn", "setup-high-4kn")
    creating = named or action in ("setup", "setup-geometry")
    if not base.exists():
        assert creating
        base.mkdir(mode=0o700)
        (base / "owner").write_text(name + "\n")
    assert not base.is_symlink() and base.stat().st_uid == 0
    assert (base / "owner").read_text() == name + "\n"
    state = base / "active.json"
    saved = base / "manual-restore.json"
    image = base / (nonce + ".img")
    if action == "setup-high-4kn" or (base / "high-fs").exists():
        assert action in ("setup-high-4kn", "remove"), "Use the bounded extent verifier for this sparse image"
        image = base / "high-fs" / image.name
    control = base / (nonce + ".socket")
    # The public control-port selector appends .0 to this path prefix.
    socket_path = Path(str(control) + ".0")
    environment = dict(os.environ, TGT_IPC_SOCKET=str(control))
    target = "iqn.2026-10.dev.soba:tgt-" + nonce

    def adm(*arguments):
        result = subprocess.run(["tgtadm", "--lld", "iscsi", *arguments], env=environment,
                                capture_output=True, text=True, check=True, timeout=10)
        return result.stdout

    def add_disk(path, block_size, scsi_id=None, removable=False):
        adm("--mode", "logicalunit", "--op", "new", "--tid", "1", "--lun", "1",
            "--backing-store", str(path), "--blocksize", block_size, "--bstype", "rdwr")
        if scsi_id is not None:
            adm("--mode", "logicalunit", "--op", "update", "--tid", "1", "--lun", "1",
                "--params", "scsi_id=" + scsi_id)
        if removable:
            adm("--mode", "logicalunit", "--op", "update", "--tid", "1", "--lun", "1",
                "--params", "removable=1,scsi_sn=" + nonce[:12])

    def disk_store(path):
        summary = adm("--mode", "target", "--op", "show")
        assert re.findall(r"^Target [0-9]+: (.+)$", summary, re.MULTILINE) == [target]
        disk = summary.split("LUN: 1\n", 1)[1]
        identifier = re.search(r"^\s*SCSI ID: (.+)$", disk, re.MULTILINE).group(1).strip()
        assert "Backing store path: " + str(path) + "\n" in disk and "Block size: 4096" in disk
        store = dict(scsiID=identifier, size=path.stat().st_size, backing=str(path))
        if re.search(r"^\s*Removable media: Yes$", disk, re.MULTILINE):
            serial = re.search(r"^\s*SCSI SN: (.+)$", disk, re.MULTILINE).group(1).strip()
            store.update(removable=True, serial=serial)
        return store

    def disk_status(path):
        backing = base / "fault-fs" / image.name if (base / "fault-fs").is_mount() and path == image else path
        return dict(targets=[target], stores=[disk_store(backing)], imageSHA256=media_digest(path))

    def offline_store(path):
        record = json.loads(saved.read_bytes())
        assert record["nonce"] == nonce
        assert record["bootID"] != boot_id(), "Restore requires a different guest boot"
        store = record["store"]
        assert store["backing"] == str(path) and store["size"] == path.stat().st_size
        assert re.fullmatch(r"IET     [0-9a-f]{28}", store["scsiID"])
        assert not daemon_running(), "Expected the private target to be offline"
        assert not subprocess.check_output(["ss", "-H", "-ltn", "sport = :3260"], text=True).strip()
        return store

    def export(path, block_size, scsi_id, policy, chap, removable=False):
        with (base / "tgtd.log").open("a") as log:
            daemon = subprocess.Popen(["tgtd", "--foreground", "--iscsi",
                                       "portal=127.0.0.1:3260,nop_interval=5,nop_count=3"],
                                      env=environment, stdin=subprocess.DEVNULL, stdout=log,
                                      stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + 10
        while not socket_path.exists():
            assert daemon.poll() is None, (base / "tgtd.log").read_text()
            assert time.monotonic() < deadline, "TGT private control socket did not appear"
            time.sleep(0.05)
        assert not adm("--mode", "target", "--op", "show").strip()
        adm("--mode", "target", "--op", "new", "--tid", "1", "--targetname", target)
        # TGT keeps its controller at LUN 0. Exercise a real disk at LUN 1.
        add_disk(path, block_size, scsi_id, removable)
        configure_target(adm, policy)
        if chap == "yes":
            adm("--mode", "account", "--op", "new", "--user", "test-user",
                "--password", "correct horse battery staple")
            adm("--mode", "account", "--op", "bind", "--tid", "1", "--user", "test-user")
        # A reconnecting initiator may already be waiting when this export is restored.
        adm("--mode", "target", "--op", "bind", "--tid", "1", "--initiator-address", "127.0.0.1")
        adm("--mode", "target", "--op", "bind", "--tid", "1", "--initiator-name",
            "iqn.2026-10.dev.soba:tgt-probe-" + nonce)
        parameters = adm("--mode", "target", "--op", "show", "--tid", "1")
        actual_digests = verify_target(parameters, policy)
        summary = adm("--mode", "target", "--op", "show")
        assert "Block size: " + block_size in summary
        # Retain actual daemon settings; no authentication response or payload is logged.
        (base / "settings.txt").write_text(summary + "\n" + parameters)
        return {"target": target, "lun": 1, "headerDigest": actual_digests["header"],
                "dataDigest": actual_digests["data"], "blockSize": int(block_size), "chap": chap == "yes",
                "targetNOPInterval": 5}

    if creating:
        fault = options.pop() if action == "setup-fault-4kn" else None
        mounted_fault = False
        if fault is not None:
            mounted_fault = fault in storage_fault.MOUNTED_OPERATIONS
        digest, chap, block_size, expected_hash = options
        policy = parse_policy(digest, legacy_single=True)
        assert chap in ("yes", "no")
        assert block_size in ("512", "4096")
        assert not state.exists() and not image.exists() and not socket_path.exists()
        if action == "setup-high-4kn":
            assert block_size == "4096" and expected_hash == "high-4kn-v1"
            high_capacity_fixture.create(image, nonce)
        else:
            incoming = staging / (nonce + ".img")
            assert incoming.is_file() and not incoming.is_symlink()
            if action in ("setup-geometry", "setup-named-geometry") or mounted_fault:
                assert block_size == "4096"
                geometry = geometry_fixture.validate(incoming)
                if named:
                    assert geometry["diskGUID"] == nonce
            else:
                assert incoming.stat().st_size == 128 * 1048576
            with incoming.open("rb") as stream:
                assert hashlib.file_digest(stream, "sha256").hexdigest() == expected_hash
            shutil.copyfile(incoming, image)
            image.chmod(0o600)
            incoming.unlink()
        state.write_text(json.dumps({"nonce": nonce, "target": target, "chap": chap, "named": named, "removable": removable,
                                     "blockSize": block_size, "digest": digest}))
        scsi_id = None
        if named:
            assert block_size == "4096"
            scsi_id = "IET     " + uuid.UUID(nonce).hex[:28]
            # Start with a durable seed before the initiator is allowed to log in.
            for entry in (image, state, base / "owner", base, base.parent):
                sync_entry(entry)
        backing = image
        if action == "setup-fault-4kn":
            backing = storage_fault.start(image, fault)
        print(json.dumps(export(backing, block_size, scsi_id, policy, chap, removable)))
    else:
        assert action in ("snapshot", "remove", "status", "swap-serial", "swap-medium", "save", "restore")
        assert options == (["manual"] if action == "save" else [])
        active = json.loads(state.read_text())
        assert active["nonce"] == nonce and active["target"] == target
        replacement = base / (nonce + "-replacement.img")
        current = replacement if active.get("replaced") else image
        if action == "status":
            assert active.get("named")
            if saved.exists() and not daemon_running():
                offline_store(current)
                print(json.dumps(dict(bootID=boot_id(), targets=[], stores=[], sessionCount=0,
                                      imageSHA256=media_digest(current))))
            else:
                print(json.dumps(disk_status(current)))
        elif action == "save":
            assert active.get("named") and active["blockSize"] == "4096"
            record = dict(nonce=nonce, bootID=boot_id(), store=disk_store(current))
            # Persist only the restore metadata. Never synchronize the backing file here.
            temporary = saved.with_suffix(".tmp")
            temporary.write_text(json.dumps(record))
            sync_entry(temporary)
            temporary.replace(saved)
            sync_entry(base)
            print(json.dumps(record))
        elif action == "restore":
            store = offline_store(current)
            if socket_path.exists():
                # An unclean boot can leave the old root-owned filesystem socket behind.
                assert socket_path.is_socket() and not socket_path.is_symlink() and socket_path.stat().st_uid == 0
                socket_path.unlink()
            export(current, active["blockSize"], store["scsiID"],
                   parse_policy(active["digest"], legacy_single=True), active["chap"], active.get("removable", False))
            restored = disk_status(current)
            assert restored["stores"] == [store]
            saved.unlink()
            print(json.dumps(restored))
        elif action in ("swap-serial", "swap-medium"):
            assert active.get("named") and current == image and not replacement.exists()
            assert image.stat().st_size == 128 * 1048576
            before = disk_store(image)
            same_drive = action == "swap-medium"
            assert same_drive == before.get("removable", False) == active.get("removable", False)
            # Detach the original before cloning it. Both stores belong to this one disposable VM.
            adm("--mode", "logicalunit", "--op", "delete", "--tid", "1", "--lun", "1")
            shutil.copyfile(image, replacement)
            replacement.chmod(0o600)
            with replacement.open("r+b") as stream:
                stream.seek(8191 * 4096)
                stream.write(bytes([0x55]) * (4 * 4096))
            identifier = before["scsiID"] if same_drive else "IET     " + uuid.uuid4().hex[:28]
            add_disk(replacement, "4096", identifier, same_drive)
            active["replaced"] = True
            state.write_text(json.dumps(active))
            print(json.dumps(disk_status(replacement)))
        elif action == "snapshot":
            # Never add a sync: the initiator's flush must already have completed.
            output = staging / (nonce + "-snapshot.img")
            assert not output.exists()
            shutil.copyfile(current, output)
            output.chmod(0o600)
            os.chown(output, staging.stat().st_uid, staging.stat().st_gid)
            print(hashlib.sha256(output.read_bytes()).hexdigest())
        else:
            summary = adm("--mode", "target", "--op", "show")
            targets = re.findall(r"^Target \d+: (.+)$", summary, re.MULTILINE)
            assert targets in ([], [target])
            # Normal deletion refuses an active session; never use --force.
            if targets:
                adm("--mode", "target", "--op", "delete", "--tid", "1")
            if active["chap"] == "yes" and "test-user" in adm("--mode", "account", "--op", "show"):
                adm("--mode", "account", "--op", "delete", "--user", "test-user")
            assert not adm("--mode", "target", "--op", "show").strip()
            adm("--mode", "system", "--op", "delete")
            remove_closed_socket(socket_path)
            if (base / "fault-fs").is_mount():
                unmount_fault_fs(base)
            image.unlink()
            if active.get("replaced"):
                replacement.unlink()
            state.unlink()
            saved.unlink(missing_ok=True)
            print("PASS: disposable TGT target, backstore and daemon removed")


if __name__ == "__main__":
    main()
