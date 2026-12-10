# Kurazuna 1.0 beta 3の既知の制限と推奨

## 日本語

Kurazuna 1.0 beta 3を使う前に、次の制限と推奨を確認してください。ここに書いた動作を確かめた環境は、最後の「試験した範囲」にまとめています。

### macOS 27.3以降が必要

Kurazuna 1.0 beta 3には、macOS 27.3以降が必要です。それより前のmacOSでは使えません。macOS 27.3の正式版が公開されるまでは、macOS 27.3 Release Candidateで使ってください。

### 新しいディスクの論理セクタは512バイトに

サーバで新しいディスク（LUN）を作るときは、論理セクタの大きさを512バイトにしてください（サーバの設定では、論理ブロックサイズやブロックサイズと呼ばれることがあります）。ストレージの管理者にディスクの用意を依頼するときは、論理セクタの大きさを512バイトにするよう伝えてください。論理セクタが4096バイトのディスク（4Kセクタのディスク）は、Kurazunaを通して初期化することに対応していません。ほかにも、下の「4Kセクタのディスク」などに書いた制限があります。Kurazunaは、論理セクタが512バイトの新しいディスクを、物理セクタが4096バイトでも512バイトセクタのディスクとして扱います。

多くのサーバでは512バイトがデフォルトです。TrueNASでは、iSCSIウィザードの「Sharing Platform」で「Modern OS」を選ぶと、4Kセクタのディスクになります。ウィザードでは、最初に選ばれている「VMware」のままにするか、「Legacy OS」を選んでください（どちらも512バイトです）。エクステントを個別に追加する場合は、「Logical Block Size」をデフォルトの512のままにしてください。TrueNASを日本語で表示している場合は、バージョンによって、これらの項目が「共有プラットフォーム」「最新のOS」「レガシーOS」「論理ブロックサイズ」と表示されます。

使っているディスクが4Kセクタかどうかは、サーバの管理画面やツールで論理セクタの大きさを見て確かめてください（TrueNASでは、エクステントの「Logical Block Size」）。サーバを管理していない場合は、ストレージの管理者に確かめてもらってください。すでに使っている4Kセクタのディスクは、下の「4Kセクタのディスク」などに書いた制限の範囲で、そのまま使えます。4Kセクタで作った新しいディスクは、データを入れる前に、論理セクタが512バイトのディスクとして作り直してください。すでにデータがあるディスクの論理セクタの大きさは変えないでください。ほかのOSなどでは中身を読めなくなることがあり、Kurazunaでも、4Kセクタのディスクを512バイトに変えると、読み出し専用でのみ接続できるようになることがあります。4Kセクタのディスクのファイルを512バイトセクタのディスクに移すときは、論理セクタが512バイトの新しいディスクを作って、ファイルをコピーしてください。

この節のサーバのデフォルトとTrueNASの設定についての説明は、公開されている資料とソースコードに基づいています。TrueNASでは確かめていません。論理セクタの大きさを変えたディスクについての説明は、Kurazunaのつくりとパーティションマップのしくみに基づくもので、下の「試験した範囲」の試験には含まれません。

### 新しいディスクにはAPFSを

新しくディスクを用意するときは、APFSでフォーマットしてください。WindowsやLinuxなど、ほかのOSと同じディスクを使う場合はexFATを選んでください。

### Mac OS拡張のディスク

Mac OS拡張でフォーマットしたディスクでは、サーバが書き込みを拒否しても、そのことが保存したアプリに伝わらない場合があります。アプリが保存できたように見えても、ディスクには前の内容が残っていることがあります。Kurazunaは失敗した書き込みを検出すると、そのディスクへの書き込みを止めます。このときは、下の「Kurazunaがディスクへの書き込みを止めたとき」の手順でディスクを取り出してください。

- 512バイトセクタのMac OS拡張のディスクは、これまでと同じく読み書きできます。
- 4KセクタのディスクにMac OS拡張ボリュームが含まれる場合は、読み出し専用でのみ接続できます（「接続」メニューから「読み出し専用で接続」を選択します）。

大切なデータを保存するディスクは、ファイルをAPFSの新しいディスクに移すことをお勧めします。4KセクタのMac OS拡張のディスクからは、読み出し専用で接続してファイルをコピーしてください。

### 4Kセクタのディスク

4Kセクタのディスクに書き込めるのは、GUIDパーティションマップを使用していて、すべてのボリュームがAPFSまたはexFATの場合だけです。ディスクにEFIシステムパーティションがあっても書き込めます（EFIシステムパーティションはマウントされません）。それ以外の4Kセクタのディスクは、読み出し専用でのみ接続できます（「接続」メニューから「読み出し専用で接続」を選択します）。

**保存の失敗が伝わる時点。** 4KセクタのAPFSとexFATのディスクでは、サーバが書き込みを拒否しても、ファイルへの書き込みや通常の同期（`fsync`）は成功したように見えます。保存に失敗したことがアプリに伝わるのは、アプリがディスクへの完全な同期（`F_FULLFSYNC`）を求めたときだけです。Kurazunaは失敗した書き込みを検出するとそのディスクへの書き込みを止め、ディスクの行に「接続が中断されました」と表示します。このときは、直前に保存したファイルがディスクに残っていない可能性があります。下の「Kurazunaがディスクへの書き込みを止めたとき」の手順で取り出してから接続し直し、ファイルを確かめてください。

**Kurazunaの機能拡張が終了したとき。** 4Kセクタのディスクは、macOSのディスクイメージの補助プロセスを通して接続しています。この接続では、ディスクを扱っているKurazunaのファイルシステム機能拡張が終了したり、その置き場所のボリュームが強制的にマウント解除されたりすると、その後のファイルへの書き込み、通常の同期（`fsync`）、完全な同期（`F_FULLFSYNC`）が成功したと報告されたまま、サーバには何も保存されません。終了の直前に保存したファイルも失われることがあります。macOS 27.3 Release Candidateでの試験では、APFSとexFATのどちらのディスクでも、機能拡張を意図的に終了させた後、書き込みを続けた間ずっと成功が報告され、ボリュームは取り出しの手順を行うまでマウントされたままでした。macOS 27.3 beta 2での試験でも、書き込みを続けた約20秒の間ずっと成功が報告され、自然には止まりませんでした。Kurazunaを使わない通常のディスクイメージでも、macOS 27.2.1、27.3ベータ版、27.3 Release Candidateで、成功と報告された書き込みが失われることを確かめています。512バイトセクタのディスクでは、macOS 27.3 beta 2での試験で、次の同期が失敗を返しました（macOS 27.3 Release Candidateでは確かめていません）。通常の使用で機能拡張がどのくらいの頻度で終了するかは確かめていません。Kurazunaを使わないディスクイメージでの確認は、下の「試験した範囲」の試験には含まれません。

このときは、下の「Kurazunaの機能拡張が終了した後の取り出し」の手順でディスクを取り出し、機能拡張が終了する前後に保存したファイルを確かめてください。

**消去、パーティション作成、初期化。** beta 3では、4Kセクタのディスクの消去、パーティション作成、初期化をKurazunaを通して行うことには対応していません。試験で `diskutil` やディスクユーティリティを使って消去とパーティション作成を行うと、Kurazunaはパーティションマップやフォーマットの変更を止め、ディスクへの書き込みを停止しました。APFSのディスクを消去したりパーティションを作成したりすると、変更が止まる前に既存のボリュームが削除され、サーバのディスクにボリュームは残りませんでした。`diskutil` やディスクユーティリティは完了や成功と表示することがあり、その後もMacにはボリュームが表示されて書き込めるように見えますが、サーバには何も保存されていません。このようになった場合は、ディスクを強制的に取り出してください。消去したディスクに接続し直すと、ディスクユーティリティで初期化するよう案内が表示されますが、4Kセクタのディスクではこの操作に対応していません。

- ディスクの中身を消したい場合は、ボリューム内のファイルを削除してください。
- 別のフォーマットやパーティション構成が必要な場合は、ストレージの管理者にディスクの用意を依頼してください。

### 保存中にサーバとの接続が途切れたとき

ファイルを保存している途中でサーバとの接続が途切れると、Kurazunaは自動で接続し直します。接続し直した後、途切れる前に送った書き込みが終わったことをサーバに確認してから、保存を続けます。512バイトセクタと4Kセクタのどちらのディスクでも同じです。

試験では、次の場合に自動で接続し直し、保存したファイルは書き込んだ内容と一致しました（tgtとLIOは、LinuxのiSCSIターゲットです）。

- 512バイトセクタのAPFSのディスク：保存中の約5秒の切断、サーバの再起動（tgt）、サーバの約60秒の停止（tgt）、サーバでの書き込みの約50秒の遅れ（LIO）
- 4KセクタのAPFSのディスク：保存中の約5秒の切断、接続が途切れたときにサーバで書き込みが終わっていなかった場合、同期の応答が届かなかった場合
- 4KセクタのexFATのディスク：保存中の約5秒の切断と、サーバで書き込みが終わっていなかった場合（後者はtgtとmacOS 27.3 beta 2だけで確かめました）

これらはbeta 2とその開発中の版での試験です。beta 3では接続の処理を作り直しており、同じ処理の開発中の版で確かめたのは、macOS 27.3 beta 2での保存中と読み出し中の約5秒の切断などだけです。

接続し直したときに、途切れる前の書き込みがサーバでまだ終わっていない場合にKurazunaが待つことを試験で確かめたのは、tgtだけです。LIOでは、サーバが前の書き込みを終えるまで接続し直すことを受け付けなかったため、Kurazunaが待つ場面になりませんでした。

**接続を回復できない場合。** 接続を回復できないまま約2分たつと、Kurazunaはそのディスクへの書き込みを止めます。512バイトセクタのディスクでは、beta 2として配布した版で、サーバが接続を拒み続けた場合（約120秒）と、サーバが応答しなくなった場合（tgtで約121秒、LIOで126〜128秒）に、書き込みを止めることを確かめました。4Kセクタのディスクでは、サーバが応答しなくなった場合を、beta 2と同じ処理の開発中の版で確かめました。サーバが戻っても、書き込みは自動では再開しません。このときは、保存したアプリに成功と報告された内容も、ファイルに残っていないことがあります。

- 4Kセクタのディスクでは、書き込みを止めるまで約2分待った通常の同期（`fsync`）が成功を返し、その後の書き込みと通常の同期もしばらく成功を返しました。失敗が伝わったのは、さらに後の書き込みと完全な同期（`F_FULLFSYNC`）だけでした。ファイルはディスクに残らず、接続が途切れる前に同期が成功していた分も読めませんでした。
- 512バイトセクタのディスクでは、待っていた通常の同期（`fsync`）が、書き込みを止めたときに失敗を返しました。保存のたびに通常の同期だけを求めた試験では、それまでに成功と報告された分もファイルに残っていませんでした。保存のたびにアプリが完全な同期（`F_FULLFSYNC`）を求めた場合に、成功と報告された分がファイルに残っていたことは、再接続の処理を変更する前の版でだけ確かめています。

下の「Kurazunaがディスクへの書き込みを止めたとき」の手順で取り出してから接続し直し、直前に保存したファイルを確かめてください。

**スリープ。** ファイルの保存中にMacがスリープした場合の動作は確かめていません。保存が終わってからMacをスリープさせてください。

### ファイルをメモリに対応付けて保存するアプリ

ファイルをメモリに対応付けて保存するアプリでは、サーバが書き込みを拒否しても、最初の同期が成功を返すことがあります。512バイトセクタではAPFS、exFAT、Mac OS拡張で、4KセクタではAPFSとexFATで起こりました。Kurazunaがディスクへの書き込みを止めた場合は、直前に保存したファイルがディスクに残っていない可能性があります。下の「Kurazunaがディスクへの書き込みを止めたとき」の手順で取り出してから接続し直し、ファイルを確かめてください。

### サーバからのデータが検査に通らなかったとき

Kurazunaは、サーバとやり取りするデータをCRC32Cのダイジェストで検査するようサーバに求め、サーバが受け入れた場合はこの検査を使います。サーバから受け取ったデータがこの検査に通らなかった場合、Kurazunaは、一緒に届いたほかのデータも、検査に通ったものを含めて捨ててから、接続し直します。捨てたデータに含まれていたサーバの応答は失われます。サーバが書き込みを拒否した応答が含まれていた場合は、Kurazunaはすぐにはディスクへの書き込みを止めず、接続し直した後にその書き込みを送り直します。サーバがもう一度拒否すれば、通常どおり書き込みを止めます。成功と報告された前の書き込みについてサーバが一度だけ報告する失敗（遅延エラー）が含まれていた場合は、その失敗が失われ、保存したアプリに伝わらないことがあります。この節の内容はKurazunaのコードの確認に基づくもので、サーバを使った試験では起きていません。下の「試験した範囲」の試験には含まれません。今後のリリースで修正します。

### Kurazunaがディスクへの書き込みを止めたとき

Kurazunaは、サーバへの書き込みが失敗したときや、接続を回復できなかったときに、そのディスクへの書き込みを止めます。試験では、サーバが書き込みを拒否したときや、4Kセクタのディスクの消去やパーティション作成を止めたときは、Kurazunaのウインドウが前面にあれば約6秒以内に、ディスクの行に「接続が中断されました」と、保存中だったファイルについての警告が表示されました。接続を回復できなかったときも、同じ表示になりました。Kurazunaのウインドウが画面に表示されていないときに、書き込みを止めたことが知らされるかは確かめていません。保存中に問題が起きたと思われるときは、Kurazunaのウインドウを開いてディスクの状態を確かめてください。

書き込みを止めた後も、Macにはそのディスクのファイルが表示されます。このとき表示される内容や開いた内容には、サーバに保存されていない変更が含まれていることがあり、開けないファイルもあります。試験では、接続し直すと、ファイルは保存する前の内容に戻っていました。この状態のファイルを頼りにしないでください。

次の手順でディスクを取り出します。

1. アプリで開いている書類があれば、別のディスクに保存します。
2. Kurazunaのウインドウで、ディスクの行の「強制的に取り出す…」をクリックします。
3. 確認の画面で「強制的に取り出す」をクリックします。ディスクに保存されていない変更内容は失われます。
4. サーバの状態を確かめてからディスクに接続し直し、直前に保存したファイルを確かめます。

先に「取り出す」をクリックした場合は、ディスクを取り出せなかったことを知らせる画面が表示され、そこからも「強制的に取り出す…」で取り出せます。取り出しが終わるまで、20秒ほどかかったことがあります。

サーバが書き込みを拒否した後の4KセクタのexFATのディスクでは、macOS 27.3 Release Candidateでの試験で、「取り出す」をクリックするとボリュームはマウント解除されましたが、ディスクを取り出せなかったことを知らせる画面が表示され、サーバとの接続は強制的に取り出すまで残りました。画面はディスクユーティリティでディスクを確認するよう案内しましたが、このときボリュームとディスクはすでにMacに表示されなくなっていました。この場合も「強制的に取り出す…」で取り出してください。

Kurazunaの機能拡張が終了したときは、この手順では取り出せません。下の「Kurazunaの機能拡張が終了した後の取り出し」の手順で取り出してください。

### Kurazunaの機能拡張が終了した後の取り出し

ディスクを扱っているKurazunaのファイルシステム機能拡張が終了すると、ディスクのセクタの大きさにかかわらず、Kurazunaのウインドウに「接続中のディスクを確認」と表示され、ディスクの行には「接続を確認してください」と表示されます。表示が変わるまで、数秒間「接続済み」のままのことがあります。この状態では、「取り出す」や「強制的に取り出す…」では取り出せません。次の手順で取り出してください。

1. アプリで開いている書類があれば、別のディスクに保存します。
2. ターミナルで `diskutil unmount force "/Volumes/ボリューム名"` を実行します。表示された「diskNsM」の「diskN」の部分を使って、続けて `diskutil eject diskN` を実行します。ボリュームがすでにマウント解除されている場合は、代わりに `hdiutil info` を実行し、「Disk.img」の行の下に表示された「/dev/diskN」の「diskN」を使って `diskutil eject diskN` を実行します（この場合の手順は確かめていません）。
3. Kurazunaのウインドウで「もう一度確認」をクリックしてから、ディスクに接続し直します。
4. 機能拡張が終了する前後に保存したファイルを確かめます。

この手順は、macOS 27.3 beta 2で、APFSのボリュームが1つの、512バイトセクタと4Kセクタのディスクで確かめています。macOS 27.3 Release Candidateでは、4KセクタのAPFSとexFATのディスクで、「取り出す」や「強制的に取り出す…」では取り出せないことと、手順2のコマンドで取り出せることを確かめました。このとき、手順3は試していません。

### 暗号化されたAPFSボリューム

暗号化されたAPFSボリュームは、接続してもロックされたままで、パスワードを求める画面は表示されませんでした。ターミナルで `diskutil apfs unlockVolume` にボリュームの識別子を指定してロックを解除すると、マウントされて読み書きできました。ディスクユーティリティでロックを解除できるかは確かめていません。

### 取り外し可能と報告されるディスク

サーバが取り外し可能と報告するディスクは、セクタの大きさにかかわらず、通信が途切れたときやMacがスリープから復帰したときに自動で再接続せず、停止します。上の「Kurazunaがディスクへの書き込みを止めたとき」の手順で強制的に取り出してから接続し直してください。この動作は、実際のサーバでは確かめていません。

### シンプロビジョニングのディスク

サーバのディスクがシンプロビジョニング（データを書き込んだ分だけサーバの容量を使う方式）の場合、Macでファイルを削除しても、サーバの容量は空きません。Kurazunaは、使わなくなった領域をサーバに知らせる命令（UNMAP。TRIMとも呼ばれます）を送りません。また、Kurazunaが使うディスクイメージを通しては、ファイルの削除で空いた領域がmacOSからKurazunaに伝わりません。ファイルの削除と書き込みを繰り返すと、Macに表示される空き領域が十分にあっても、サーバの使用済み領域は増え続けることがあります。サーバのストレージプールの使用済み領域と空き領域は、サーバの管理画面やツールで確かめてください。

この節の内容は、Kurazunaのつくりと、tgtとLIO以外のiSCSIターゲットを使った利用者からの報告、ディスクイメージだけを使ったMacでの確認に基づいています。下の「試験した範囲」の試験には含まれません。

### 試験した範囲

このページの動作は、LinuxのiSCSIターゲットであるtgtとLIOだけで確かめました。試験には公開前の開発中の版とbeta 2として配布した版を使い、macOS 27.2.1、macOS 27.3 beta 2、macOS 27.3 Release Candidateで確かめました。一部の条件は、開発中の版だけ、どれかのmacOSだけ、またはどちらかのターゲットだけで確かめています。

beta 3として配布する版そのものは、macOS 27.3 Release Candidateを入れた仮想マシンとLIOで、各条件を1回試験しました。確かめたのは次のとおりです。

- 512バイトセクタのAPFSのディスクの読み書き、保存中の約5秒の切断からの回復、サーバが書き込みを拒否したときに、同期が失敗を返し、Kurazunaがそのディスクへの書き込みを止めて警告を表示し、「強制的に取り出す…」で取り出せること
- 4KセクタのAPFSとexFATのディスクの読み書きと、4KセクタのAPFSのディスクでの保存中の約5秒の切断からの回復
- 「アップデートを確認…」があるbeta 1と、beta 2から、「アップデートを確認…」でbeta 3にアップデートできること（ディスクの接続中はアップデートが始まらず、取り出した後にアップデートできました。アップデートの後も、追加したサーバが一覧に残り、同じディスクに読み書きで接続できました）
- macOS 27.2.1では、beta 3のアプリが起動せず、beta 2の「アップデートを確認…」ではbeta 3にmacOS 27.3が必要と表示されて、アップデートが入らないこと

正式版のmacOS 27.3では、まだ確かめていません。市販のNAS、Windows Server、そのほかのiSCSIターゲットでは、このページの動作を確かめていません。

## English

Before you use Kurazuna 1.0 beta 3, review these limitations and recommendations. The environments in which this behavior was checked are summarized in “What was tested” at the end.

### macOS 27.3 or later is required

Kurazuna 1.0 beta 3 requires macOS 27.3 or later and can’t be used on earlier versions of macOS. Until the final release of macOS 27.3 is available, use the macOS 27.3 Release Candidate.

### Use 512-byte logical sectors for new disks

When you create a new disk (LUN) on the server, set its logical sector size to 512 bytes (some servers call this setting the logical block size or block size). If a storage administrator prepares the disk for you, ask for a logical sector size of 512 bytes. Initializing a disk with a logical sector size of 4096 bytes (a disk with 4K sectors) through Kurazuna isn’t supported, and such disks have other limitations described below in “Disks with 4K sectors” and other sections. Kurazuna treats a new disk with 512-byte logical sectors as a disk with 512-byte sectors, even if its physical sector size is 4096 bytes.

Many servers use 512 bytes by default. In TrueNAS, choosing Modern OS as the Sharing Platform in the iSCSI Wizard creates a disk with 4K sectors. In the wizard, keep VMware, which is selected initially, or choose Legacy OS (both use 512 bytes). If you add an extent yourself, leave its Logical Block Size at the default, 512.

To find out whether a disk you already use has 4K sectors, check its logical sector size in the server’s own management tools (in TrueNAS, the extent’s Logical Block Size), or ask your storage administrator. You can keep using a disk with 4K sectors within the limitations described below in “Disks with 4K sectors” and other sections. If you’ve already created a new disk with 4K sectors, create it again with 512-byte logical sectors before you store data on it. Don’t change the logical sector size of a disk that already holds data. Other systems may no longer be able to read the disk, and if a disk with 4K sectors is changed to 512 bytes, Kurazuna may be able to connect it only read-only. To move files from a disk with 4K sectors to a disk with 512-byte sectors, create a new disk with 512-byte logical sectors and copy the files to it.

The server defaults and TrueNAS settings in this section are based on published documentation and source code. They haven’t been checked with TrueNAS. What this section says about disks whose logical sector size was changed is based on how Kurazuna and partition maps work, and isn’t part of the testing described in “What was tested” below.

### Use APFS for new disks

When you prepare a new disk, format it as APFS. If you also use the disk with another operating system, such as Windows or Linux, choose ExFAT.

### Mac OS Extended disks

On disks formatted as Mac OS Extended, the app that saved a file may not learn that the server refused the write. The app can appear to have saved while the disk still holds the earlier contents. When Kurazuna detects a failed write, it stops writing to that disk. Eject the disk as described in “When Kurazuna stops writing to a disk” below.

- Disks with 512-byte sectors formatted as Mac OS Extended remain readable and writable, as in earlier betas.
- A disk with 4K sectors that contains a Mac OS Extended volume can be connected only read-only (choose Connect Read-Only from the Connect menu).

For disks that hold important data, we recommend moving the files to a new APFS disk. To copy files from a Mac OS Extended disk with 4K sectors, connect it read-only.

### Disks with 4K sectors

Kurazuna can write to a disk with 4K sectors only when the disk uses a GUID partition map and every volume is APFS or ExFAT. A disk that also has an EFI system partition can be written to; the EFI system partition isn’t mounted. Other disks with 4K sectors can be connected only read-only (choose Connect Read-Only from the Connect menu).

**When a failed save is reported.** On APFS and ExFAT disks with 4K sectors, writing to a file and an ordinary sync (`fsync`) can appear to succeed even when the server refuses the write. An app learns that the save failed only when it asks for a full sync to the disk (`F_FULLFSYNC`). When Kurazuna detects the failed write, it stops writing to the disk and shows “Connection interrupted” in the disk’s row. The most recently saved files may then be missing from the disk. Eject the disk as described in “When Kurazuna stops writing to a disk” below, connect it again and check the files.

**If Kurazuna’s extension ends.** Disks with 4K sectors are attached through macOS’s disk image helper process. On this attachment, if Kurazuna’s file system extension that serves the disk ends, or the volume holding the disk is forcibly unmounted, later writes to files, ordinary syncs (`fsync`) and full syncs (`F_FULLFSYNC`) continue to report success while nothing is saved to the server. Files saved just before the extension ended can be lost too. In testing on the macOS 27.3 Release Candidate, on both APFS and ExFAT disks, after the extension was ended on purpose, success was reported for as long as writing continued, and the volume stayed mounted until the steps for ejecting it were carried out. In testing on macOS 27.3 beta 2, too, success was reported for the whole 20 seconds or so that writing continued, and it didn’t stop by itself. With ordinary disk images without Kurazuna, writes reported as successful were also lost on macOS 27.2.1, the macOS 27.3 beta and the macOS 27.3 Release Candidate. On disks with 512-byte sectors, the next sync reported the failure in testing on macOS 27.3 beta 2 (not checked on the Release Candidate). How often the extension ends in normal use hasn’t been measured. The checks with ordinary disk images without Kurazuna aren’t part of the testing described in “What was tested” below.

Eject the disk as described in “Ejecting a disk after Kurazuna’s extension ends” below, then check the files saved shortly before and after the extension ended.

**Erasing, partitioning and initializing.** In beta 3, erasing, partitioning or initializing a disk with 4K sectors through Kurazuna isn’t supported. When a disk was erased or partitioned with `diskutil` or Disk Utility in testing, Kurazuna stopped the change to the partition map or format and stopped writing to the disk. When an APFS disk was erased or partitioned, its existing volumes were deleted before the change was stopped, and no volume remained on the server’s disk. `diskutil` and Disk Utility can still report that the operation finished or succeeded, and your Mac may still show a volume that appears writable, although nothing is stored on the server. If this happens, force eject the disk. When you connect an erased disk again, you’re asked to initialize it in Disk Utility, which isn’t supported for disks with 4K sectors.

- To clear a disk, delete the files on its volume.
- If you need another format or partition layout, ask your storage administrator to provide the disk.

### If the connection to the server drops while you save

If the connection to the server drops while a file is being saved, Kurazuna reconnects automatically. After reconnecting, Kurazuna asks the server to confirm that the writes sent before the connection dropped have finished, and continues saving only after the server answers. This is the same for disks with 512-byte sectors and disks with 4K sectors.

In testing, Kurazuna reconnected automatically in the following cases (tgt and LIO are Linux iSCSI targets), and the saved file matched what was written:

- APFS disks with 512-byte sectors: a disconnection of about 5 seconds while saving, a server restart (tgt), the server stopped for about 60 seconds (tgt), and a write delayed by about 50 seconds at the server (LIO)
- APFS disks with 4K sectors: a disconnection of about 5 seconds while saving, a write that the server hadn’t finished when the connection dropped, and a lost answer to a sync
- ExFAT disks with 4K sectors: a disconnection of about 5 seconds while saving and a write that the server hadn’t finished (the latter checked only with tgt on macOS 27.3 beta 2)

These tests were run with beta 2 and its pre-release builds. Beta 3 reworks connection handling; with a development build that has the same handling, only disconnections of about 5 seconds while saving and reading, and similar cases, were checked on macOS 27.3 beta 2.

Kurazuna was seen waiting for an earlier write that was still unfinished at the server only with tgt. LIO didn’t accept the new connection until it had finished the earlier write, so Kurazuna never had to wait.

**If the connection can’t be restored.** If the connection can’t be restored for about two minutes, Kurazuna stops writing to the disk. On disks with 512-byte sectors, the beta 2 release build was seen to stop writing when the server kept refusing the connection (after about 120 seconds) and when the server stopped answering (after about 121 seconds with tgt and 126 to 128 seconds with LIO). On disks with 4K sectors, a server that stopped answering was tested with a development build that has the same code as beta 2. Writing doesn’t resume automatically when the server comes back. Data that the saving app was told had been saved may then be missing from the file.

- On disks with 4K sectors, the ordinary sync (`fsync`) that waited about two minutes until Kurazuna stopped writing reported success, and the writes and ordinary syncs after it also reported success for a while. Only later writes and the full sync (`F_FULLFSYNC`) reported the failure. The file wasn’t kept on the disk, and even data whose sync had succeeded before the connection dropped couldn’t be read.
- On disks with 512-byte sectors, the ordinary sync (`fsync`) that was waiting reported the failure when Kurazuna stopped writing. When only ordinary syncs were requested after each save, even the data reported as saved before then was missing from the file in testing. That everything reported as saved was in the file when the app asked for a full sync (`F_FULLFSYNC`) after each save was checked only on a version from before the reconnection change.

Eject the disk as described in “When Kurazuna stops writing to a disk” below, connect it again and check the files you saved most recently.

**Sleep.** What happens when your Mac sleeps while a file is being saved hasn’t been tested. Let the save finish before you put your Mac to sleep.

### Apps that save through memory-mapped files

In apps that save a file by mapping it into memory, the first sync can report success even when the server refuses the write. This happened with APFS, ExFAT and Mac OS Extended on disks with 512-byte sectors, and with APFS and ExFAT on disks with 4K sectors. If Kurazuna has stopped writing to a disk, the most recently saved files may not be on the disk. Eject the disk as described in “When Kurazuna stops writing to a disk” below, connect it again and check the files.

### If data from the server fails its check

Kurazuna asks to use CRC32C digests to check the data exchanged with the server, and uses them when the server accepts them. If data received from the server fails this check, Kurazuna also discards the other data that arrived with it, including data that passed the check, and then reconnects. Answers from the server in the discarded data are lost. If one of them was the server refusing a write, Kurazuna doesn’t stop writing to the disk at once; it sends the write again after reconnecting, and if the server refuses it again, Kurazuna stops writing to the disk as usual. If one of them reported that an earlier write, already reported as successful, had failed (a deferred error, which the server reports only once), that failure can be lost, and the app that saved the file isn’t told. This section is based on a review of Kurazuna’s code, and the behavior hasn’t been seen in testing with a server. It isn’t part of the testing described in “What was tested” below. This will be fixed in a later release.

### When Kurazuna stops writing to a disk

Kurazuna stops writing to a disk when a write to the server fails or when the connection can’t be restored. In testing, when the server refused a write or when Kurazuna stopped an erase or partitioning of a disk with 4K sectors, the disk’s row showed “Connection interrupted” and a warning about the file being saved within about 6 seconds if the Kurazuna window was in front. The same appeared when the connection couldn’t be restored. Whether you’re told that writing stopped when the Kurazuna window isn’t on screen hasn’t been tested. If you think something went wrong while saving, open the Kurazuna window and check the disk.

After Kurazuna stops writing to a disk, your Mac still shows the files on it. What you see or open then may include changes that weren’t saved to the server, and some files may not open. In testing, after the disk was connected again, the files showed their contents from before the save. Don’t rely on files in this state.

To eject the disk:

1. If an app has documents open, save them to another disk.
2. In the Kurazuna window, click Force Eject… in the disk’s row.
3. In the confirmation, click Force Eject. Any changes not saved to the disk are lost.
4. Check the server, connect the disk again, then check the files you saved most recently.

If you click Eject first, a message says that the disk couldn’t be ejected, and you can click Force Eject… there instead. Ejecting took about 20 seconds in one test.

In testing on the macOS 27.3 Release Candidate, on ExFAT disks with 4K sectors after the server refused a write, clicking Eject unmounted the volume, but a message still said that the disk couldn’t be ejected, and the connection to the server remained until the disk was force ejected. The message suggested checking the disk in Disk Utility, but by then the volume and the disk no longer appeared on the Mac. In this case too, click Force Eject… to eject the disk.

If Kurazuna’s extension has ended, these steps can’t eject the disk. Follow “Ejecting a disk after Kurazuna’s extension ends” below instead.

### Ejecting a disk after Kurazuna’s extension ends

If Kurazuna’s file system extension that serves a disk ends, whatever the disk’s sector size, the Kurazuna window shows “Check Connected Disks”, and the disk’s row shows “Check this connection”. The row can still show “Connected” for a few seconds. In this state, Eject and Force Eject… can’t eject the disk. Eject it as follows:

1. Save any open documents to another disk.
2. In Terminal, run `diskutil unmount force "/Volumes/volume name"`. Using the “diskN” part of the “diskNsM” it reports, then run `diskutil eject diskN`. If the volume is already unmounted, run `hdiutil info` instead, find the “/dev/diskN” listed below the line for “Disk.img”, and run `diskutil eject diskN` (this case hasn’t been tested).
3. In the Kurazuna window, click Check Again, then connect to the disk again.
4. Check the files saved shortly before and after the extension ended.

This procedure was checked on macOS 27.3 beta 2, on disks with 512-byte sectors and disks with 4K sectors that had a single APFS volume. On the macOS 27.3 Release Candidate, it was checked on APFS and ExFAT disks with 4K sectors that Eject and Force Eject… can’t eject the disk and that the commands in step 2 eject it; step 3 wasn’t tried there.

### Encrypted APFS volumes

An encrypted APFS volume stayed locked after the disk was connected, and no password prompt appeared. After the volume was unlocked in Terminal with `diskutil apfs unlockVolume` and the volume’s identifier, it was mounted and could be read and written. Unlocking in Disk Utility hasn’t been tested.

### Disks reported as removable

Whatever their sector size, disks that the server reports as removable don’t reconnect automatically after a network interruption or after your Mac wakes from sleep; they stop instead. Force eject the disk as described in “When Kurazuna stops writing to a disk” above, then connect it again. This behavior hasn’t been checked with a real server.

### Thin-provisioned disks

If the server’s disk is thin-provisioned (it uses space on the server only for data that has been written), deleting files on your Mac doesn’t free space on the server. Kurazuna doesn’t send the command that tells the server which space is no longer in use (UNMAP, also known as TRIM). In addition, the space freed by deleting files isn’t passed from macOS to Kurazuna through the disk image that Kurazuna uses. If you keep deleting and writing files, the used space on the server can keep growing even while your Mac shows plenty of free space. Check the used and free space of the server’s storage pool with the server’s own management tools.

This section is based on how Kurazuna works, on a report from a user of an iSCSI target other than tgt and LIO, and on a check on a Mac that used a disk image alone. It isn’t part of the testing described in “What was tested” below.

### What was tested

The behavior on this page was checked only with tgt and LIO, two iSCSI targets for Linux. Testing used pre-release builds and the beta 2 release build, on macOS 27.2.1, macOS 27.3 beta 2 and the macOS 27.3 Release Candidate. Some conditions were checked only with pre-release builds, on only one of the macOS versions or with only one of the targets.

The beta 3 release build itself was tested with LIO on a virtual machine running the macOS 27.3 Release Candidate, with one run per condition. These were checked:

- Reading and writing an APFS disk with 512-byte sectors, and recovery from a disconnection of about 5 seconds while saving. When the server refused a write, the sync reported the failure, Kurazuna stopped writing to the disk and showed a warning, and Force Eject… ejected the disk.
- Reading and writing APFS and ExFAT disks with 4K sectors, and recovery from a disconnection of about 5 seconds while saving to an APFS disk with 4K sectors
- Updating to beta 3 with Check for Updates… from beta 2 and from a beta 1 that has this command. The update didn’t start while a disk was connected and could be installed after the disk was ejected. After the update, the added server was still listed and the same disk could be connected for reading and writing.
- On macOS 27.2.1, the beta 3 app didn’t open, and beta 2’s Check for Updates… showed that beta 3 requires macOS 27.3 and didn’t install it.

The final release of macOS 27.3 hasn’t been tested yet. The behavior on this page hasn’t been checked with commercial NAS devices, Windows Server or other iSCSI targets.
