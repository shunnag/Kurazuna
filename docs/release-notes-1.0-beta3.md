# Kurazuna 1.0 beta 3 リリースノート

## 日本語

### 新機能と変更点

- **macOS 27.3が必要に。** Kurazunaを使うには、macOS 27.3以降が必要になりました。それより前のmacOSでは使えません。macOS 27.3の正式版が公開されるまでは、macOS 27.3 Release Candidateで使ってください。
- **CPUの使用量と転送の速さ。** 開発中の版での試験では、読み書きのときにKurazunaが使うCPUの時間が減り、大きなファイルの読み書きが速くなりました。データの検査（CRC32Cのダイジェスト）にMacのプロセッサの命令を使い、受け取ったデータの複写を減らしました。サーバが対応していれば、1 MiBまでの書き込みのデータを、サーバとの1回のやり取りで送ります。速さはサーバとネットワークによって変わります。
- **送る前に取り消された命令。** サーバに送る前に取り消された読み書きの命令は、送らずに取り下げるようになりました。これまでは、サーバとの接続が失敗したものとして扱っていました。
- **命令の時間制限。** 読み書きの命令の時間制限は、命令をサーバに送ったときから数えるようになりました。これまでは、送る前に待った時間も含めていました。
- **取り消された送信の後の接続。** 送信の途中で命令が取り消されたときに、接続が通常の手順で閉じられ、送信待ちのデータがその後でサーバに届くことがありました。この場合も、接続をすぐに切断するようにしました。
- **4Kセクタのディスクの確認の画面。** 4Kセクタのディスクに読み出し専用で接続するよう案内する画面の説明を、EFIシステムパーティションがあるディスクにも合うように直しました。
- **既知の制限の更新。** 新しいディスクを論理セクタ512バイトで作ることの推奨、Kurazunaのファイルシステム機能拡張が終了したときの注意と取り出し方、シンプロビジョニングのディスクの空き領域についての説明、サーバからのデータが検査に通らなかったときの動作を、既知の制限に加えました。

### 動作環境

- Appleシリコンを搭載したMac
- macOS 27.3以降

### 既知の制限

詳しくは「[Kurazuna 1.0 beta 3の既知の制限と推奨](known-limitations-beta3.md)」を確認してください。主な制限は次のとおりです。

- 新しいディスクは、論理セクタを512バイトにしてサーバで作ってください。4Kセクタのディスクには、下に書いたような制限があります。
- 4Kセクタのディスクでは、サーバが書き込みを拒否しても、保存に失敗したことがアプリに伝わるのは、アプリが完全な同期（`F_FULLFSYNC`）を求めたときだけです。
- 4Kセクタのディスクでは、Kurazunaのファイルシステム機能拡張が終了すると、その後の書き込みと同期が成功したと報告されたまま、サーバには何も保存されません。機能拡張が終了した後は、ディスクのセクタの大きさにかかわらず、「取り出す」や「強制的に取り出す…」ではディスクを取り出せず、ターミナルでの操作が必要です。
- 4Kセクタのディスクの消去、パーティション作成、初期化には対応していません。
- Mac OS拡張のディスクでは、サーバが拒否した書き込みが保存したアプリに伝わらないことがあります。4KセクタのMac OS拡張のディスクは読み出し専用でのみ接続できます（「接続」メニューから「読み出し専用で接続」を選択します）。新しいディスクにはAPFS（ほかのOSと同じディスクを使う場合はexFAT）をお勧めします。
- ファイルをメモリに対応付けて保存するアプリでは、サーバが書き込みを拒否しても、最初の同期が成功を返すことがあります。
- 保存中に接続が途切れ、約2分たっても接続を回復できない場合、Kurazunaはそのディスクへの書き込みを止めます。このとき、成功と報告された保存もファイルに残っていないことがあります。ディスクを強制的に取り出してから接続し直し、直前に保存したファイルを確かめてください。
- 接続し直したときに、途切れる前の書き込みがサーバでまだ終わっていない場合の動作は、tgt（LinuxのiSCSIターゲット）だけで確かめています。保存中にMacがスリープした場合の動作は確かめていません。
- Kurazunaのウインドウが画面に表示されていないときに、書き込みを止めたことが知らされるかは確かめていません。
- 暗号化されたAPFSボリュームは、接続してもロックされたままです。ターミナルの `diskutil apfs unlockVolume` でロックを解除できます。
- サーバが取り外し可能と報告するディスクは、512バイトセクタでも、通信が途切れたときやMacがスリープから復帰したときに自動で再接続せず、停止します。交換された別のディスクに書き込まないための動作です。強制的に取り出してから接続し直してください。実際のサーバでは確かめていません。
- シンプロビジョニングのディスクでは、Macでファイルを削除しても、サーバの容量は空きません。
- サーバがCRC32Cのダイジェストを受け入れていて、サーバから受け取ったデータが検査に通らなかった場合、Kurazunaは一緒に届いたデータを、検査に通ったものも含めて捨ててから接続し直します。捨てたデータにサーバが書き込みを拒否した応答があった場合は、すぐにはディスクへの書き込みを止めずに、その書き込みを送り直します。前の書き込みについてサーバが一度だけ報告する失敗があった場合は、その失敗がアプリに伝わらないことがあります。コードの確認で見つけたもので、サーバを使った試験では起きていません。今後のリリースで修正します。
- 新しいディスクについての推奨と、シンプロビジョニングのディスクの項目を除き、上の動作は、項目に断りがない限り、LinuxのiSCSIターゲットであるtgtとLIOで、公開前の開発中の版とbeta 2として配布した版を使って確かめました。beta 3として配布する版そのものは、macOS 27.3 Release Candidateを入れた仮想マシンとLIOで、各条件を1回試験しました。確かめたのは、512バイトセクタのAPFSのディスクと4KセクタのAPFSとexFATのディスクの読み書き、512バイトセクタと4KセクタのAPFSのディスクでの保存中の約5秒の切断からの回復、512バイトセクタのAPFSのディスクでサーバが書き込みを拒否したときの動作、beta 1とbeta 2から「アップデートを確認…」でアップデートできること、macOS 27.2.1ではbeta 3のアプリが起動せず、beta 2の「アップデートを確認…」でもbeta 3が入らないことです。上の制限は、この版では確かめ直していません。正式版のmacOS 27.3と、市販のNAS、Windows Server、そのほかのiSCSIターゲットでは確かめていません。

### アップデートについて

- beta 1とbeta 2からは、「Kurazuna」メニューの「アップデートを確認…」でアップデートできます。「アップデートを自動的に確認」を有効にしている場合は、自動で確認されます。
- アップデートする前に、接続中のディスクをすべて取り出してください。ディスクが接続されている間は、アップデートは始まりません。
- macOS 27.3より前のmacOSでは、beta 3にアップデートできません。先にmacOSをアップデートしてください。macOSをアップデートできない場合は、beta 2（macOS 27.2.1以降）をお使いください。beta 2は、GitHubのリリースのページから引き続きダウンロードできます。「アップデートを確認…」ではbeta 2は表示されなくなるため、beta 1からbeta 2に移るときは、ディスクを取り出してアプリを終了してから、ダウンロードしたbeta 2のアプリで入れ替えてください。
- 「Kurazuna」メニューに「アップデートを確認…」がない最初のbeta 1をお使いの場合は、ディスクを取り出してアプリを終了してから、ダウンロードしたbeta 3のアプリで一度だけ入れ替えてください。
- beta 1からbeta 2へのアップデートの試験では、アップデートの後も前の版のファイルシステム機能拡張のプロセスが動き続け、新しい接続のたびに応答しました（ディスクは新しい版の機能拡張が処理しました）。アップデートの後は、Macを再起動することをお勧めします。

## English

### What’s new

- **macOS 27.3 required.** Kurazuna now requires macOS 27.3 or later. It can’t be used on earlier versions of macOS. Until the final release of macOS 27.3 is available, use the macOS 27.3 Release Candidate.
- **Processor use and transfer speed.** In testing with development builds, Kurazuna used less processor time when reading and writing, and large files were read and written faster. Checking data (CRC32C digests) now uses your Mac’s processor instructions, and received data is copied less often. If the server allows it, up to 1 MiB of write data is sent in a single exchange with the server. Speed depends on the server and the network.
- **Commands cancelled before they’re sent.** A read or write command that’s cancelled before it’s sent to the server is now withdrawn without being sent. Previously, the connection to the server was treated as failed.
- **Time limits for commands.** The time limit for a read or write command now starts when the command is sent to the server. Previously, the time spent waiting to send it counted too.
- **The connection after a cancelled send.** When a command was cancelled while its data was being sent, the connection could be closed in the usual way, and data waiting to be sent could still reach the server. Kurazuna now disconnects at once in this case too.
- **The message for disks with 4K sectors.** The message that asks you to connect a disk with 4K sectors read-only now also fits disks that have an EFI system partition.
- **Updated known limitations.** The known limitations now recommend creating new disks with 512-byte logical sectors, warn about what happens when Kurazuna’s file system extension ends and explain how to eject the disk then, explain free space on thin-provisioned disks, and describe what happens when data from the server fails its check.

### Requirements

- A Mac with Apple silicon
- macOS 27.3 or later

### Known limitations

For details, see “[Kurazuna 1.0 beta 3 known limitations and recommendations](known-limitations-beta3.md)”. The main limitations are:

- Create new disks on the server with 512-byte logical sectors. Disks with 4K sectors have limitations like those below.
- On disks with 4K sectors, an app learns that a save failed because the server refused the write only when the app asks for a full sync (`F_FULLFSYNC`).
- On disks with 4K sectors, if Kurazuna’s file system extension ends, later writes and syncs continue to report success while nothing is saved to the server. After the extension ends, whatever the disk’s sector size, Eject and Force Eject… can’t eject the disk, and you need to use Terminal.
- Erasing, partitioning and initializing disks with 4K sectors isn’t supported.
- On Mac OS Extended disks, the app that saved a file may not learn that the server refused the write. Mac OS Extended disks with 4K sectors can be connected only read-only (choose Connect Read-Only from the Connect menu). For new disks, we recommend APFS, or ExFAT if you also use the disk with another operating system.
- In apps that save a file by mapping it into memory, the first sync can report success even when the server refuses the write.
- If the connection drops while you save and can’t be restored for about two minutes, Kurazuna stops writing to the disk. Saves reported as successful may then be missing from the file. Force eject the disk, connect it again and check the files you saved most recently.
- What happens when a write sent before the connection dropped is still unfinished at the server after reconnecting was checked only with tgt (a Linux iSCSI target). What happens when your Mac sleeps during a save hasn’t been tested.
- Whether you’re told that Kurazuna stopped writing to a disk when the Kurazuna window isn’t on screen hasn’t been tested.
- Encrypted APFS volumes stay locked after the disk is connected. You can unlock them in Terminal with `diskutil apfs unlockVolume`.
- Disks that the server reports as removable, including disks with 512-byte sectors, don’t reconnect automatically after a network interruption or after your Mac wakes from sleep; they stop instead. This keeps Kurazuna from writing to a different disk that replaced the original. Force eject the disk, then connect it again. This hasn’t been checked with a real server.
- On thin-provisioned disks, deleting files on your Mac doesn’t free space on the server.
- When the server accepts CRC32C digests and data received from it fails the check, Kurazuna also discards the data that arrived with it, including data that passed the check, and reconnects. If the server had refused a write in that data, the write is sent again instead of Kurazuna stopping writing at once, and a failure that the server reports only once for an earlier write can be lost without the app being told. This was found by reviewing the code, hasn’t been seen in testing with a server and will be fixed in a later release.
- Except for the recommendation for new disks, the item on thin-provisioned disks and where an item says otherwise, the behavior above was observed in testing with tgt and LIO, two iSCSI targets for Linux, using pre-release builds and the beta 2 release build. The beta 3 release build itself was tested with LIO on a virtual machine running the macOS 27.3 Release Candidate, with one run per condition: reading and writing APFS disks with 512-byte sectors and APFS and ExFAT disks with 4K sectors, recovery from a disconnection of about 5 seconds while saving to APFS disks with 512-byte and 4K sectors, a write refused by the server on an APFS disk with 512-byte sectors, updating from beta 1 and beta 2 with Check for Updates…, and, on macOS 27.2.1, that the beta 3 app doesn’t open and that beta 2’s Check for Updates… doesn’t install it. The limitations above weren’t checked again with this build. None of this has been checked on the final release of macOS 27.3, or with commercial NAS devices, Windows Server or other iSCSI targets.

### About updating

- From beta 1 and beta 2, choose Check for Updates… from the Kurazuna menu. If “Automatically check for updates” is turned on, Kurazuna also checks for you.
- Eject all connected disks before you update. While a disk is connected, the update doesn’t start.
- Beta 3 can’t be installed on macOS earlier than 27.3. Update macOS first. If you can’t update macOS, keep using beta 2 (macOS 27.2.1 or later). Beta 2 remains available to download from its release page on GitHub. Because Check for Updates… no longer offers beta 2, to move from beta 1 to beta 2, eject your disks and quit the app, then replace it with the downloaded beta 2 app.
- If you use the first beta 1, whose Kurazuna menu has no Check for Updates… command, eject your disks and quit the app, then replace it once with the downloaded beta 3 app.
- In testing of the update from beta 1 to beta 2, the earlier version’s file system extension process kept running after the update and responded to each new connection, while the disks were handled by the new version’s extension. We recommend restarting your Mac after the update.
