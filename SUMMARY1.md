# SUMMARY1 — Kura v0.1: 弱いパスワードの付け替え支援

## 変更内容

対象ファイルは `kura.py`（単一ファイルのまま）と新規の `test_kura.py` の2つだけ。ボールト形式（version 1）、scryptパラメータ（n=2^15, r=8, p=1）、AES-256-GCMの暗号化方式、パスキーのコード（`create_passkey` / `sign_assertion`）には変更なし。`kura.py` の差分は追加のみで、既存行の削除はゼロ。

### `kura.py`

- **`password_weakness(pw)`**（新規関数）：弱い理由のリストを返す。
  - 12文字未満 → `12文字未満`
  - 文字種（小文字・大文字・数字・記号）が1種類だけ → `1種類の文字のみ（数字）` など
- **`audit` コマンド**（`_audit`）：全エントリを1行ずつ表示。タイトル・ユーザー名・長さ・作成からの経過日数（`created_at` からの日数）・弱い理由を含む。重複タイトル（大文字小文字を区別しない）は `[重複タイトル]` と注記。最後に `N entries, M weak` を表示。パスワードは表示しない。終了コードは常に0。
- **`rotate <query> [length]`**（`_rotate` / `Vault.rotate_password`）：
  - `find_entries(query)` が**ちょうど1件**のときだけ実行。既定の長さは20。
  - 旧パスワードは `previous_passwords` に `{password, rotated_at}` として追記（任意キー。このキーがない古いボールトもそのまま開ける）。
  - 新しいパスワードを標準出力に表示（`get` と同じく平文表示）。
  - 0件・2件以上なら何も変更せず、標準エラーに理由を出して終了コード1（2件以上のときは該当エントリを列挙）。長さが正の整数でなければ終了コード2。
- **`delete <query>`**（`_delete` / `Vault.delete_entry`）：`find_entries(query)` がちょうど1件のときだけ削除し、`deleted: <title> (<user>)` を表示。0件・2件以上なら何も変更せず終了コード1。
- **`_single_match`**：rotate と delete で共通の「ちょうど1件」判定。
- モジュール冒頭の docstring に全コマンドの一覧を追加（従来は usage 表示に一覧がなかった）。

### `test_kura.py`（新規）

標準ライブラリの `unittest` のみ（追加依存なし）。すべて一時ディレクトリ内の使い捨てボールトと、実行ごとに生成される使い捨てマスターパスワードで動く。`KURA_VAULT` は全サブプロセスに必ず設定するので、`~/.kura/vault.json` には触れない。

- `test_full_flow`：init → add ×5 → audit → rotate（2回＋長さ指定）→ get → audit → 拒否ケース（0件・2件・長さ不正）→ delete（拒否・成功）→ gen → list。
  - rotate前後でボールトが開けること、旧パスワードが `previous_passwords` に順に残ること、rotate後の `get` が新しい値を返すこと、delete後にエントリが消えていること、auditが弱いものだけを拾うことをすべて検証。
  - 拒否ケースは「ボールトの中身がバイト単位で変わらないこと」も確認。
  - ボールトのファイルモード0600、envelope の version・kdf パラメータも確認。
- `test_old_vault_without_history_key_still_works`：`previous_passwords` を持たない古いエントリを audit / rotate できること。
- `test_audit_classification`：弱い判定の境界（12文字ちょうど、1種類、記号のみ など）。
- `test_generate_password_length`：`gen` の長さ。

## 新コマンドの使い方と実行例

```
kura audit                       # 全エントリの弱さ一覧（終了コードは常に0）
kura rotate <query> [length]     # ちょうど1件に絞れたら新しいパスワードに置換（既定20）
kura delete <query>              # ちょうど1件に絞れたら削除
```

実行例（使い捨てボールト、`KURA_VAULT=<tmp>/vault.json KURA_PASSWORD=<使い捨て>`）。ここに表示されるパスワードはすべて使い捨てで、デモの最後に削除済み：

```
$ kura init
vault created: /tmp/tmp.qqyviIkLYT/vault.json
$ kura add "Example Bank" hokuto 'hunter22' https://example-bank.invalid
added: Example Bank (hokuto)
$ kura add "Forum" hokuto 'K9#mQ2vLp8zR4nWx'
added: Forum (hokuto)
$ kura add "Shop" hokuto 'shop1234'
added: Shop (hokuto)

$ kura audit
[WEAK] Example Bank  hokuto  len=8  age=0日  理由: 12文字未満
[ok  ] Forum  hokuto  len=16  age=0日
[WEAK] Shop  hokuto  len=8  age=0日  理由: 12文字未満
3 entries, 2 weak

$ kura rotate Bank
rotated: Example Bank (hokuto)
  pass: QQX4!y*nf*j%z$V7J%5D
$ kura rotate Shop 16
rotated: Shop (hokuto)
  pass: e^vDGSKn2*Kc2nvY

$ kura rotate hokuto        # 3件にマッチ → 何も変更しない
error: 'hokuto' matches 3 entries; nothing changed:
  - Example Bank  hokuto
  - Forum  hokuto
  - Shop  hokuto
exit=1

$ kura delete Forum
deleted: Forum (hokuto)
$ kura audit
[ok  ] Example Bank  hokuto  len=20  age=0日
[ok  ] Shop  hokuto  len=16  age=0日
2 entries, 0 weak
```

注：rotate後の `get` は新しい値を返す。旧値は `previous_passwords` としてボールト内に残るが、CLIからは表示しない。

## テスト実行結果（全出力）

コマンド：`cd ~/workspace/passmgr && /tmp/kura-venv/bin/python -m unittest -v test_kura`
（依存は `/tmp/kura-venv` に `cryptography` `cbor2` `dilithium-py` を入れて実行。システムの python3 には未インストールだった。）

```
test_audit_classification (test_kura.KuraCLITest.test_audit_classification) ... ok
test_full_flow (test_kura.KuraCLITest.test_full_flow) ... /home/hatch/workspace/passmgr/kura.py:79: ResourceWarning: unclosed file <_io.TextIOWrapper name='/tmp/kura-test-gc6vwz04/vault.json' mode='r' encoding='utf-8'>
  env = json.loads(open(path, encoding="utf-8").read())
ResourceWarning: Enable tracemalloc to get the object allocation traceback

--- audit (before rotate) ---
[WEAK] Alpha Digits  alphauser  len=6  age=0日  理由: 12文字未満、1種類の文字のみ（数字）
[WEAK] Beta Lower  betauser  len=11  age=0日  理由: 12文字未満、1種類の文字のみ（小文字）
[ok  ] Gamma Strong  gammauser  len=20  age=0日
[ok  ] Dup Site  dupuser1  len=20  age=0日  [重複タイトル]
[ok  ] Dup Site  dupuser2  len=20  age=0日  [重複タイトル]
5 entries, 2 weak

ok
test_generate_password_length (test_kura.KuraCLITest.test_generate_password_length) ... ok
test_old_vault_without_history_key_still_works (test_kura.KuraCLITest.test_old_vault_without_history_key_still_works)
A vault written before previous_passwords existed must still be ... /home/hatch/workspace/passmgr/kura.py:79: ResourceWarning: unclosed file <_io.TextIOWrapper name='/tmp/kura-test-2_tkmz02/vault.json' mode='r' encoding='utf-8'>
  env = json.loads(open(path, encoding="utf-8").read())
ResourceWarning: Enable tracemalloc to get the object allocation traceback
ok

----------------------------------------------------------------------
Ran 4 tests in 9.364s

OK
exit=0
```

ResourceWarning 2件は既存の `Vault.open`（`kura.py` の `open(path).read()` がファイルを閉じていない）によるもので、今回の変更とは無関係。挙動には影響しないため修正はしていない。

## 既存機能の確認（パスキー含む）

1. **`demo_engawa.py`：未完了（失敗）**。ボールトのパートは PASS したが、`register/begin` で HTTP 409 `その名前は既に使われています`（ユーザー名 `kura-probe-1204` が本番Engawaに既に存在）。パスキーの処理に到達する前に失敗した。
   - 名前を変えたり、本番の管理APIで既存ユーザーを確認・無効化したりはしていない（本番への書き込みになるため）。
   - 対応案：既存の `kura-probe-1204` の状態を確認して整理するか、デモの名前を新しいものに変えてよいか指示をもらえれば、再実行する。
2. **パスキーのオフライン往復テスト（代替）**：`/tmp/kura-checks/passkey_roundtrip.py`（リポジトリ外、ネットワーク不使用）。
   - ML-DSA-44：`create_passkey` → `sign_assertion` → ML-DSA 検証 OK
   - ES256：同上、ECDSA 検証 OK
   - 両方を保存後にボールトを開き直して読める OK
   - これは署名の正しさを確認したもので、Engawa本番との相互運用は確認していない。
3. **旧版との互換性**（手動、`/tmp/kura-orig/kura.py` は変更前のコピー）：旧版で作ったボールトを新版で audit / rotate / delete でき、新版で書いたボールトを旧版で get / list できた。

## 制約の遵守

- 本物のボールト（`~/.kura/vault.json`）とマスターパスワードには触れていない（存在もしない）。すべて使い捨てのパスワードと一時ボールト。
- gitのcommit / push、デプロイ、公開はしていない。作業は `~/workspace/passmgr/` 内（`kura.py`, `test_kura.py`, `SUMMARY1.md`）のみ。`__pycache__` は Python 実行で更新されている。
- `/tmp/kura-venv`（依存用の仮想環境）と `/tmp/kura-checks`、`/tmp/kura-orig` はリポジトリ外の作業用。

## 判断事項（別の読み方をした点）

- 「1種類の文字しか含まない」は、小文字・大文字・数字・記号（英数字以外）の4分類で数えた。日本語など非ASCII文字は「記号」扱い。
- 「作成日の経過日数」は `(現在時刻 - created_at) // 86400` の日数。
- 重複タイトルの判定は大文字小文字を区別しない（`find_entries` の検索と揃えた）。
- rotate の既定長は仕様どおり20。長さ指定が0以下・整数でない場合は終了コード2。
- rotate / delete の拒否は終了コード1、使い方の誤りは2。audit は常に0。
- 新パスワードの表示は `get` と同じ平文の標準出力（仕様どおり）。

## 未対応・残課題

- `demo_engawa.py` の本番Engawaでのエンドツーエンド確認（上記）。
- `Vault.open` の ResourceWarning（既存、未修正）。
- 件数表示は単数形を区別していない（エントリが1件のとき「1 entries」）。
