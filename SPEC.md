# Portable Editorial Assurance Receipt — 共通接続仕様（公開候補・未承認）

**`agt-portable-receipt-v1` / `agt-portable-status-v1`、仕様版 `1.0-draft`**
  
独立Verifierと発行側を分離する媒体非依存の契約候補。仕様版は **1.0-draft** に固定する。公開・ライセンス許諾・本番採用を意味しない。
この文書は公開候補の `SPEC.md` と発行側の `RECEIPT_SPEC.md` でバイト一致する共通仕様スナップショット。参照Verifierの検査規則と適合試験を正本の候補とし、将来の正式固定後は版・ダイジェストを指定して発行側に取り込む。非公開の生成・抽出ロジックは対象外。

## 1. 分離する責務

- 編集アプリ：原典取得、AI生成・独立意味判定、重要主張・条件の照合、人間の承認、証拠と改版・失効管理、署名鍵の保護。本文の過不足、事実性、編集判断には人間の確認が必要。
- 共通契約：承認済みの本文、最小限の根拠・主張・構造化規則、版、時点、署名済み状態を独立再検査できる形へ変換する。原典全文・内部ID・担当者ID・プロンプト・下書き・独自評価基準は含めない。
- 独立Verifier候補：信頼済み鍵による署名、記事との厳密な一致、主張分割の位置・連続性、根拠参照の整合性、提出された有限規則の再計算および署名済み状態の鮮度をローカルで検査する。原典取得や秘密鍵を必要としない。
- 公開ページやCMSとの接続は別工程。署名された記録自体は原典の真正性、実際にCMSに掲載されたこと、自然言語の意味抽出の完全性、一般的な事実性・法的適否を証明しない。読者が記事本文を実際に比較できることが必要。

## 2. JSON, 署名, ハッシュ

外側の JSON は厳密に次の3項目を持つ。

    {"algorithm":"Ed25519","payload":"BASE64_UTF8_JSON","signature":"BASE64_64_BYTE_ED25519"}

- BASE64 は RFC 4648 の標準アルファベット・必須パディング・改行なし（再符号化で完全一致）。`payload` を復号した **受信したままの UTF-8 バイト列** が署名対象であり、JSONを再直列化して署名確認してはいけない。発行側のJSONエンコーディングは任意だが、上記の厳格な入力制約を満たす必要がある。本方式は RFC 8785 を要求しない。未署名の外側には意味データを追加しない。
- Ed25519 は保守される暗号ライブラリを使用。秘密鍵・公開鍵は32バイトの生の形式、署名は64バイト。 `kid = lowercase hex SHA-256(公開鍵32バイト)`。アルゴリズムは固定であり受信データの指定による方式変更は不可。
- 署名メッセージは、レシートなら ASCII `AGT-PORTABLE-RECEIPT-v1` とNUL 1バイトを連結したもの、状態なら ASCII `AGT-PORTABLE-STATUS-v1` とNUL 1バイト、続いて復号した payload の元バイト列。外側と内側の方式は同じ固定値でなければならない。この区別で異なる種類の署名を転用できない。
- JSONの重複キー、浮動小数、NaN、無限大、無効なUTF-8・孤立サロゲートは禁止。整数は ±(2^53 − 1) 以内。JSON木は深さ64・値100,000個以内、payload 1,048,576バイト、外側ファイル2,097,152バイト以内。仕様にないフィールドを受け入れない。
- 記事ハッシュは次の連結バイト列の SHA-256（小文字16進）。 `AGT-ARTICLE-v1` ASCII + NUL、要素数 unsigned 32-bit big-endian（見出し1＋段落数）、各要素に UTF-8 バイト長 uint32be とそのUTF-8バイト列を順に連結。見出しと段落の境界も保護する。NFC/NFKC、空白削除、改行統一等による再正規化は行わない。署名済みの記事オブジェクトと外部から渡された記事オブジェクトの内容も直接比較する。HTMLページからの抽出・正規化は本版の対象外。
- レシートハッシュは復号済み payload の元バイト列のみの SHA-256。状態記録がこの値と識別子を参照する。同一JSON値でもバイト列が違えば別のレシートハッシュになる。
- 日時はUTC ISO8601（末尾 `Z` または `+00:00`、小数秒0〜6桁）。時刻の真実性は発行者・利用環境に依存し、外部時刻認証は含まない。

## 3. レシート payload

| 項目 | 制約・意味 |
|---|---|
| schema / spec_version / model_version | `agt-portable-receipt-v1` / `1.0-draft` / `AGT-finite-boolean-v1` |
| algorithm / issuer_id / kid / demo | 固定Ed25519、発行者ID、鍵の指紋、デモ真偽 |
| article_id / receipt_id / context_generation | 不透明な記事識別子・不変の発行レシート識別子・文脈世代正整数。旧版のバイト列を変更・復活させない |
| article | 厳密に `{"title":string,"paragraphs":[string,…]}`。段落1〜20、見出し180文字以下、段落2000文字以下、合計6000文字以下 |
| article_sha256 | 2節の厳密な内容ハッシュ |
| verifier_version | 発行側が記録する実装版（接続仕様版とは別。独立Verifier自身の版を証明する値ではない） |
| verified_at / approved_at / issued_at | 検証・編集承認・発行時点。この順序であること |
| verdict | PASSのみ発行。FAIL/HOLD/INCONSISTENTでは発行不可 |
| scope / limitations | 保証対象の記述・固定の保証範囲外説明 |
| sources / claims | 下記の配列 |

識別子は ASCII 英数から始まり、次に英数・`_.:-` を許容、1〜96文字。ハッシュは16進小文字64桁。 `sources` は有効だった原典のみ1〜3件、各要素は厳密に `id` (s1, s2,…), `url` (最終URL、HTTPSのみ、認証・機密クエリ名・非標準ポート・IP直接指定・明白な内部ホストを拒否。DNS/HTTPアクセスは行わず、未知クエリやURLに秘密情報がないことまでは保証しない), `title`, `sha256` (固定原典テキスト), `retrieved_at` (検証日以前), `active` (true) を持つ。原典の保存本文自体は含めない。

`claims` は1〜48件、次の項目を厳密に持つ。

- `id`: c1, c2,…（内部IDではない）。 `index`: 見出し0、段落1以降。 `start,end`: その区分内の Unicode コードポイントによる半開区間。 `quote`: 厳密な該当本文。
- 昇順かつ連続する半開区間の連結で見出し・全段落の**全コードポイント**を覆うこと。重複・欠落を拒否。ただし意味上の主張分解が正しいことは保証しない。
- `kind`: factual / editorial / nonclaim。事実記述は出典参照を持つ。 `track`: factual では evidence_editorial または structured_required。その他はkindと同じ値で根拠・有限規則を持たない。
- `process_verdict`: PASSのみ。 `model_verdict,equivalence_verdict`: 単一の有限規則の場合のみ PASS、複数規則または規則なしでは null（集約値を偽装しない）。
- `conditions,unconfirmed`: 検証条件・未確認事項の公開可能な文字列配列（各20件、各1000文字以内）。意味評価の第三者形式証明とは区別する。
- `evidence`: 事実記述の場合は1〜12件、他は空。各要素は `source_id,url,sha256,local_start,local_end,page`。原典ID・URL・ハッシュが sources と一致し、local_start < local_end ≤ 120000。PDFのpageは1以上10000以内、それ以外はnull。参照元本文がないため、位置そのものの正しさ・原典内容は独立Verifierでは判定しない。
- `rules`: structured_required の場合だけ1〜20件、他は空。各要素は厳密に `id,reference_ast,candidate_ast,atom_labels,scope,model_verdict,equivalence_verdict,process_verdict` を持つ。IDはレシート全体内で r1, r2,…。規則判定は各PASSであること。内部分類IDは公開しない。

## 4. 型付き有限規則の再計算

AST は `{"atom":"p1"}`、`{"op":"NOT","arg":AST}`、`{"op":"AND","args":[AST,…]}`、`{"op":"OR","args":[AST,…]}` のいずれかのみ。AND/ORは引数2以上。原典の原子名は p1〜pN に置換し、候補原子は原典側の部分集合。原典の全原子に対して、意味ラベルを `atom_labels` に1対1で含める（同一ラベルの重複不可）。 `scope` は subject / modality / time / exceptions / metric を持つこと。不明・未確認のscopeを形式検査済みにしない。

- 原子数上限12、各AST 128ノード・深さ16。公開版の基礎制約は空、有限領域は原子の全Boolean割当（最大4096通り）。現版で任意の追加制約を受理しない。
- 同値性: 全割当で原典ASTと候補ASTが同じ値であること。AND→ORの誤変換は仮に原典条件下の含意のみ成立しても拒否。
- 4値モデル: 候補ASTを命題とし、原典ASTを唯一の条件証拠として、両立する世界の正・負極性の有無から PASS / FAIL / HOLD / INCONSISTENT を再計算する。PASSは非空かつ負極性なし。空世界はINCONSISTENTでありPASSではない。
- 同値性と4値モデル判定の双方でPASSが必要。規則単位のプロセス判定は独立に区別。公開Verifierは宣言された形式規則のみ再計算するため、発行者が本来必要な規則を漏らした場合や、自然言語の構造化が誤った場合まで形式的に発見できるわけではない。
- レシート全体で規則は最大48個、事前計算する作業上限 `Σ 2 * (原典ノード数+候補ノード数) * 2^原子数 ≤ 8,388,608`。上限超過は途中までの結果でPASSを出さず拒否。時間そのものの保証ではない。既存型付きモデルの4値判定と形式証明を利用し、暗号実装・JSONパーサ・自然言語意味解析の完全性は形式証明の対象外。

## 5. 信頼設定と状態

レシートに公開鍵を添付するだけでは発行者を証明できない。独立して認証済みの trust JSON（1〜64件の配列）を検証者が与える。発行元が同時に示す公開鍵情報・trust entry は候補の提示に過ぎず、それを自己申告のまま信頼の起点にしてはならない。各項目は `issuer_id,kid,algorithm,demo,public_key,not_before,not_after,revoked`。issuer_id と kid の組を一意にする。公開鍵のkidが一致し、鍵が失効していないこと、時刻範囲（nullは制限なし）を検査。署名発行時と検証時の両方で鍵が許可される必要がある。この版はレシートと状態が同一の信頼済み鍵で署名されることを要求する。鍵更新時は再検査・新レシート発行を要し、新しい鍵の信頼は独立に配布する。デモ鍵は署名を検査できても公開用条件を成立させない。

状態 payload は厳密に `schema,spec_version,algorithm,issuer_id,kid,demo,article_id,receipt_id,receipt_sha256,state,sequence,as_of,valid_until,reason` を持つ。前節と異なる schema（agt-portable-status-v1）で別途署名し、元レシートのissuer_id、kid、demo、article_id、receipt_id及び元バイト列ハッシュに結合する。

- state は ACTIVE / REVOKED / SUPERSEDED / REVIEW_REQUIRED。数理の4値とは別の管理状態。ACTIVE だけが許可候補。
- sequence は正整数。状態更新・失効を発行側が記録し、検証者が以前得た連番の下限（任意の `min_sequence`）を持つ場合、それ未満を拒否する。下限を持たないオフライン検証では新たな失効を検出できない。
- `issued_at ≤ as_of ≤ 検証時刻 < valid_until`、状態TTLは最大24時間。発行側は上限以内でTTLをさらに短縮できる。状態欠損・署名不正・別レシートへの結合・期限切れ・連番下限違反は UNKNOWN。過去時点の確認とリアルタイムの最新性を混同しない。
- REVOKED等にした旧レシートは、証拠を復元してもACTIVEに戻すことなく、新しい承認・新レシートを発行するのが編集システムの責任。署名の正しい起源が最新の状態を失わないよう、将来のオンライン配信で状態URL・キャッシュ期限・失効運用を設計する必要がある。
- 発行側は `reason` に内部情報・個人情報を含まない固定分類文字列を用いる。Verifierは安全な文字列形式・長さ（最大200文字）を検査し、語彙の固定や機密性は証明しない。公開時は個人情報や原典の著作権等も編集部・発行元が確認する。

## 6. 実行確認

    python verifier.py receipt-envelope.json --trust trusted-keys.json \
      --article actual-article.json --status signed-status.json

CLI は完全オフライン、鍵を収集しない。実際に比較する記事と確認済みの状態を外部から渡す。省略すると記事または状態は UNKNOWN。 `--at` は時点検証用のUTC時刻、既定は実行時計。 `--min-sequence` は独立して保持した失効連番下限。

結果を signature / structure / formal / article / status に分ける。有限規則のない記録は formal が NOT_APPLICABLE であり、意味の形式検証済みと表示しない。 `publication_valid=true` は live・信頼済み署名・構造・適用可能な有限規則・実記事との一致・期限内ACTIVEが揃ったこと **だけ** を表す接続試験フラグ。公開許諾・現時点の原典の真偽や正しさの認証ではない。

### 適合性と境界

- CLI は publication_valid が true の場合だけ終了コード0、それ以外は1（デモも含む）。個別結果は JSON で確認する。デモ例の trust は試験用の候補であり本番の信頼起点ではない。
- Leanの抽象モデルの定義・定理と実行可能な評価器を参照する。Pythonは公開ワイヤにおける原典原子の密な連番、候補の部分集合、厳格なJSON・型・ラベル・入力量上限などの条件も検査する。一般的な Lean replayRule の原子域制約より狭い入力領域であり、公開Leanの wireReplayRule は密な原子域・候補原子部分集合を追加検査する。差分試験はこの接続の検査であって、Python全体の形式証明ではない。暗号・パーサ・時刻・原典取得・自然言語抽出・運用上の状態配信・編集承認の真正性をLeanで証明したものではない。
- 非構造化の事実に対する意味対応は発行側と人間の確認に依存する。根拠ポインタを公開記録から確認することと、同値性を独立に再計算することを混同しない。
- 公開範囲・ラベル詳細・権利・特許条項・ライセンスの精査、実データでの運用受入、鍵の独立配布、状態スナップショットの公開配信は別工程。オンラインの最新性を証明する機能はこの仕様にない。

