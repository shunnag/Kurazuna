"""Sign the pinned Sparkle helpers with the identity that Xcode used for this development build."""
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path


def sign(app, team):
    app = app.resolve(strict=True)
    requirement = f'=anchor apple generic and certificate leaf[subject.OU] = "{team}"'
    subprocess.run(["codesign", "--verify", "--deep", "--strict", "-R", requirement, app], check=True)
    framework = app / "Contents/Frameworks/Sparkle.framework"
    version = framework / "Versions/B"
    nested = [version / "Autoupdate", version / "Updater.app",
              version / "XPCServices/Downloader.xpc", version / "XPCServices/Installer.xpc",
              framework]
    for obj in nested:
        if obj.resolve(strict=True) != obj:
            raise ValueError(f"Unexpected symlink in embedded Sparkle component: {obj}")
    if all(subprocess.run(["codesign", "--verify", "--strict", "-R", requirement, obj],
                          capture_output=True).returncode == 0 for obj in nested):
        return
    with tempfile.TemporaryDirectory() as temp:
        prefix = Path(temp) / "signer"
        subprocess.run(["codesign", "-d", f"--extract-certificates={prefix}", app], check=True)
        # codesign selects an exact keychain identity by the public certificate's SHA-1.
        identity = hashlib.sha1(Path(str(prefix) + "0").read_bytes()).hexdigest()
    for obj in [*nested, app]:
        subprocess.run(["codesign", "--force", "--sign", identity, "--options", "runtime",
                        "--preserve-metadata=identifier,entitlements", obj], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", "-R", requirement, app], check=True)


if __name__ == "__main__":
    sign(Path(sys.argv[1]), sys.argv[2])
