# Kurazuna 1.0 beta 2 リリースノート

## 日本語

### 新機能と変更点

- **4Kセクタのディスクへの書き込み。** GUIDパーティションマップを使用していて、すべてのボリュームがAPFSまたはexFATの4Kセクタのディスクを、読み書きできるようになりました。ディスクにEFIシステムパーティションがあっても書き込めます。Mac OS拡張ボリュームを含む4Kセクタのディスクと、GUIDパーティションマップを使用していない4Kセクタのディスクは、これまでどおり読み出し専用でのみ接続できます（「接続」メニューから「読み出し専用で接続」を選択します）。
- **より安全な再接続。** ファイルを保存している途中でサーバとの接続が途切れたとき、Kurazunaは接続し直した後、途切れる前に送った書き込みが終わったことをサーバに確認してから、保存を続けるようになりました。512バイトセクタと4Kセクタのどちらのディスクでも同じです。
- **書き込みを止めたディスクの表示。** Kurazunaがディスクへの書き込みを止めたことが、4Kセクタのディスクでも数秒で行に表示されるようになり、「取り出す」の失敗を待たずに行の「強制的に取り出す…」から取り出せるようになりました。試験では、サーバが書き込みを拒否したときは、Kurazunaのウインドウが前面にあれば約6秒以内に表示されました。
- **EFIシステムパーティション。** ディスクに接続したときに、EFIシステムパーティションをマウントしなくなりました。マウントされるのはデータのボリュームだけです。
- **beta 1からのアップデート。** beta 1からアップデートしても、追加したサーバの設定とCHAPの認証情報はそのまま使えます。

### 動作環境

- Appleシリコンを搭載したMac
- macOS 27.2.1以降

### 既知の制限

詳しくは「[Kurazuna 1.0 beta 2の既知の制限と推奨](known-limitations-beta2.md)」を確認してください。主な制限は次のとおりです。

- 4Kセクタのディスクでは、サーバが書き込みを拒否しても、保存に失敗したことがアプリに伝わるのは、アプリが完全な同期（`F_FULLFSYNC`）を求めたときだけです。
- 4Kセクタのディスクの消去、パーティション作成、初期化には対応していません。
- Mac OS拡張のディスクでは、サーバが拒否した書き込みが保存したアプリに伝わらないことがあります。4KセクタのMac OS拡張のディスクは読み出し専用でのみ接続できます（「接続」メニューから「読み出し専用で接続」を選択します）。新しいディスクにはAPFS（ほかのOSと同じディスクを使う場合はexFAT）をお勧めします。
- ファイルをメモリに対応付けて保存するアプリでは、サーバが書き込みを拒否しても、最初の同期が成功を返すことがあります。
- 保存中に接続が途切れ、約2分たっても接続を回復できない場合、Kurazunaはそのディスクへの書き込みを止めます。このとき、成功と報告された保存もファイルに残っていないことがあります。ディスクを強制的に取り出してから接続し直し、直前に保存したファイルを確かめてください。
- 接続し直したときに、途切れる前の書き込みがサーバでまだ終わっていない場合の動作は、tgt（LinuxのiSCSIターゲット）だけで確かめています。保存中にMacがスリープした場合の動作は確かめていません。
- Kurazunaのウインドウが画面に表示されていないときに、書き込みを止めたことが知らされるかは確かめていません。
- 暗号化されたAPFSボリュームは、接続してもロックされたままです。ターミナルの `diskutil apfs unlockVolume` でロックを解除できます。
- サーバが取り外し可能と報告するディスクは、512バイトセクタでも、通信が途切れたときやMacがスリープから復帰したときに自動で再接続せず、停止します。交換された別のディスクに書き込まないための変更です。強制的に取り出してから接続し直してください。実際のサーバでは確かめていません。
- これらの動作は、LinuxのiSCSIターゲットであるtgtとLIOで確かめました。試験には公開前の開発中の版を使い、最後の確認には、beta 2として配布する版そのものを使いました。市販のNAS、Windows Server、そのほかのiSCSIターゲットでは確かめていません。

### アップデートについて

- beta 1からは、「Kurazuna」メニューの「アップデートを確認…」でアップデートできます。「アップデートを自動的に確認」を有効にしている場合は、自動で確認されます。
- アップデートする前に、接続中のディスクをすべて取り出してください。ディスクが接続されている間は、アップデートは始まりません。
- macOS 27.2.1より前のmacOSでは、beta 2にアップデートできません。先にmacOSをアップデートしてください。
- 「Kurazuna」メニューに「アップデートを確認…」がない最初のbeta 1をお使いの場合は、ディスクを取り出してアプリを終了してから、ダウンロードしたbeta 2のアプリで一度だけ入れ替えてください。
- 試験では、beta 1からアップデートした後も、beta 1のファイルシステム機能拡張のプロセスが動き続け、新しい接続のたびに応答しました（ディスクは新しい版の機能拡張が処理しました）。アップデートの後は、Macを再起動することをお勧めします。

## English

### What’s new

- **Writing to disks with 4K sectors.** Disks with 4K sectors can now be read and written when they use a GUID partition map and every volume is APFS or ExFAT. A disk that also has an EFI system partition can be written to. Disks with 4K sectors that contain a Mac OS Extended volume or don’t use a GUID partition map can still be connected only read-only (choose Connect Read-Only from the Connect menu).
- **Safer reconnection.** If the connection to the server drops while a file is being saved, Kurazuna now reconnects, asks the server to confirm that the writes sent before the connection dropped have finished, and continues saving only after the server answers. This is the same for disks with 512-byte sectors and disks with 4K sectors.
- **Disks that Kurazuna stopped writing to.** When Kurazuna stops writing to a disk, including a disk with 4K sectors, the disk’s row now shows it within seconds, and you can click Force Eject… in the row without first trying Eject. In testing, when the server refused a write, this appeared within about 6 seconds if the Kurazuna window was in front.
- **EFI system partitions.** Connecting a disk no longer mounts its EFI system partition. Only the data volumes are mounted.
- **Updating from beta 1.** After you update from beta 1, the servers you added and their CHAP credentials keep working.

### Requirements

- A Mac with Apple silicon
- macOS 27.2.1 or later

### Known limitations

For details, see “[Kurazuna 1.0 beta 2 known limitations and recommendations](known-limitations-beta2.md)”. The main limitations are:

- On disks with 4K sectors, an app learns that a save failed because the server refused the write only when the app asks for a full sync (`F_FULLFSYNC`).
- Erasing, partitioning and initializing disks with 4K sectors isn’t supported.
- On Mac OS Extended disks, the app that saved a file may not learn that the server refused the write. Mac OS Extended disks with 4K sectors can be connected only read-only (choose Connect Read-Only from the Connect menu). For new disks, we recommend APFS, or ExFAT if you also use the disk with another operating system.
- In apps that save a file by mapping it into memory, the first sync can report success even when the server refuses the write.
- If the connection drops while you save and can’t be restored for about two minutes, Kurazuna stops writing to the disk. Saves reported as successful may then be missing from the file. Force eject the disk, connect it again and check the files you saved most recently.
- What happens when a write sent before the connection dropped is still unfinished at the server after reconnecting was checked only with tgt (a Linux iSCSI target). What happens when your Mac sleeps during a save hasn’t been tested.
- Whether you’re told that Kurazuna stopped writing to a disk when the Kurazuna window isn’t on screen hasn’t been tested.
- Encrypted APFS volumes stay locked after the disk is connected. You can unlock them in Terminal with `diskutil apfs unlockVolume`.
- Disks that the server reports as removable, including disks with 512-byte sectors, don’t reconnect automatically after a network interruption or after your Mac wakes from sleep; they stop instead. This keeps Kurazuna from writing to a different disk that replaced the original. Force eject the disk, then connect it again. This hasn’t been checked with a real server.
- This behavior was checked with tgt and LIO, two iSCSI targets for Linux. Testing used pre-release builds, and the final checks used the beta 2 release build itself. It hasn’t been checked with commercial NAS devices, Windows Server or other iSCSI targets.

### About updating

- From beta 1, choose Check for Updates… from the Kurazuna menu. If “Automatically check for updates” is turned on, Kurazuna also checks for you.
- Eject all connected disks before you update. While a disk is connected, the update doesn’t start.
- Beta 2 can’t be installed on macOS earlier than 27.2.1. Update macOS first.
- If you use the first beta 1, whose Kurazuna menu has no Check for Updates… command, eject your disks and quit the app, then replace it once with the downloaded beta 2 app.
- In testing, after updating from beta 1, the beta 1 file system extension process kept running and responded to each new connection, while the disks were handled by the new version’s extension. We recommend restarting your Mac after the update.
