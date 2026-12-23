// Ch.1〜8が一本のストーリーで繋がるオリジナル日本語統合教材（Codespaces / Linux実演連動）
const ORIGINAL_TEXTBOOK = [
  {
    chapter: 1,
    title: "通信の可視化：ターゲットの表と裏を覗く",
    mitreTag: "ATT&CK: T1046 (Network Service Discovery) / T1040 (Network Sniffing)",
    why: "すべての攻撃も防御も「ネットワークパケット」から始まります。アプリが裏で誰と何を話しているかを見えるようにすることが最初のステップです。",
    story: "私たちはローカル環境（Codespaces / Docker）上に模擬ターゲットとなる Web サービスを動かします。まずは攻撃を仕掛ける前に、正常な HTTP 通信と TLS 通信のヘッダ・ポート状態を Linux CLI で観察し、「平文で送られたリクエストがどう見えるか」を体感します。",
    commands: "# 1. Codespaces 内で待ち受けポートを確認\nss -tulpn\n\n# 2. ループバック通信を20パケットだけ採取して確認\nsudo tcpdump -ni lo -c 20 -w /tmp/ch1.pcap &\ncurl -vI https://example.com\n\n# 3. 採取したパケットの簡易確認\nsudo tcpdump -r /tmp/ch1.pcap -n | head -n 10",
    macCommands: "# 1. Mac で待ち受けポートを確認 (Linux の ss 相当)\nlsof -iTCP -sTCP:LISTEN -nP\n\n# 2. Mac のループバック (lo0) でパケット採取\nsudo tcpdump -ni lo0 -c 10 -w /tmp/ch1.pcap\n\n# 3. 別ターミナルまたは単発で HTTP ヘッダ観察\ncurl -vI https://example.com",
    readingGuide: [
      { cmd: "ss -tulpn (Mac: lsof -iTCP -sTCP:LISTEN -nP)", why: "攻撃者は「外に開いているポート（攻撃面）」を探し、防御者は「意図しないポート開放や不審なプロセス」を監査するために使います。", read: "オプションは t(TCP) u(UDP) l(待ち受け) p(プロセス名) n(数値表示)。Local Address 列が `127.0.0.1:7681` ならローカル限定、`0.0.0.0:7681` や `*:7681` なら外部からも接続可能な状態（設定ミスに注意）と読みます。" },
      { cmd: "tcpdump / curl -vI", why: "アプリが裏で誰と暗号化（TLS）または平文（HTTP）で通信しているか、セキュリティヘッダが付いているかを直接確かめます。", read: "tcpdump の `Flags [S]` は接続開始(SYN)、`[S.]` は応答(SYN-ACK)。curl -vI では `TLSv1.3` 等の暗号化確認や `Set-Cookie` 属性の有無を見ます。" }
    ],
    next: "通信の経路が見えたら、次は「その通信を受け取る Linux サーバーの中身（権限とログ）」を調査する Ch.2 へ進みます。",
    guideId: "tcpdump",
    puzzle: {
      question: "ターミナルで `./lab/samples/sample_eve.json` を `jq` または `grep` で調べ、ポート 3000 宛に `ET LAB Suspicious SQLi Probe` を送った攻撃元 IP (`src_ip`) を答えてください。",
      hint: "`jq -r 'select(.event_type==\"alert\") | [.src_ip, .alert.signature] | @tsv' ./lab/samples/sample_eve.json` を実行してみましょう。",
      placeholder: "例: 192.0.2.1",
      answers: ["203.0.113.45"]
    }
  },
  {
    chapter: 2,
    title: "サーバー内部の監査：Linux権限とログの読み方",
    mitreTag: "ATT&CK: T1110 (Brute Force) / T1087 (Account Discovery)",
    why: "Ch.1 で通信を見たら、次は通信を受け止める OS 側の構造（誰が何を実行できるか・誰が侵入を試みたか）をテキスト処理で素早く把握する力が必要です。",
    story: "サンプルの認証ログ `lab/samples/auth.log` には、外部 IP（203.0.113.45 等）からの SSH ブルートフォース攻撃の痕跡が記録されています。Bash のパイプ処理で攻撃元 IP を特定し、同時にサーバー内の特殊権限（SUID）を監査します。",
    commands: "# 1. サンプル認証ログから失敗回数が多いIPトップ5を抽出\ngrep \"Failed password\" ./lab/samples/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr\n\n# 2. システム内の SUID バイナリを監査\nfind /usr/bin -perm -4000 -type f 2>/dev/null",
    macCommands: "# 1. Mac 標準の grep/awk でサンプル認証ログを集計 (リポジトリ直下で実行)\ncd /Users/echo/cybersecurity-roadmap-dashboard\ngrep \"Failed password\" ./lab/samples/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr\n\n# 2. macOS での SUID バイナリ確認\nfind /usr/bin /bin -perm -4000 2>/dev/null",
    readingGuide: [
      { cmd: "grep ... | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr", why: "数万行の生ログから「今まさにブルートフォース攻撃をしている IP」を 1 秒で特定する SOC 初動調査の基本ワンライナーです。", read: "`$(NF-3)` は行末から4番目の列（IPアドレス）を抜き出します。左端に出る数字が試行回数（例: `4 203.0.113.45` なら4回失敗）で、多い順に並ぶため上位 IP を遮断・調査対象にします。" },
      { cmd: "find ... -perm -4000", why: "SUID（4000）が付いたプログラムは「一般ユーザーが実行しても所有者（多くは root）の権限で動く」ため、権限昇格の足場になり得ます。", read: "本来不要なコマンド（vim や find 等）が一覧に含まれていたら危険信号です。" }
    ],
    next: "OS の足元を固めたら、いよいよ Ch.1 で観察した「HTTP 通信の隙」を突く Web 脆弱性検証（Ch.3）へ進みます。",
    guideId: "bandit",
    puzzle: {
      question: "`./lab/samples/auth.log` を確認し、最も多く認証失敗を起こしている IP（203.0.113.45）が `09:15:22` に試した無効ユーザー名（`invalid user ???`）を答えてください。",
      hint: "`grep \"09:15:22\" ./lab/samples/auth.log` を実行して行の中身を確認しましょう。",
      placeholder: "ユーザー名を入力",
      answers: ["ubuntu"]
    }
  },
  {
    chapter: 3,
    title: "Web 攻撃の再現：HTTP の隙が引き起こす被害",
    mitreTag: "ATT&CK: T1190 (Exploit Public-Facing Application)",
    why: "Ch.1 で見た HTTP リクエストや Cookie は、入力検証や認可チェックを誤るとそのまま攻撃経路になります。",
    story: "Codespaces（Docker-in-Docker）で OWASP Juice Shop を `127.0.0.1:3000` 限定で起動し、ログイン画面や検索パラメータに入力を与えて SQL インジェクションや XSS の挙動を再現します。「クライアント側の制限だけでは防げない理由」を自分の目で確認します。",
    commands: "# 1. ローカル限定で Juice Shop を起動 (Codespacesなら自動でポート転送されます)\ndocker run --rm -d --name juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop\n\n# 2. 起動確認 (HTTP 200 が返るまで数秒待機)\ncurl -sI http://127.0.0.1:3000 | head -n 5\n\n# 演習終了後の停止:\n# docker stop juice",
    macCommands: "# 1. Mac で Docker Desktop 起動後、ローカル限定で Juice Shop を起動\ndocker run --rm -d --name juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop\n\n# 2. Mac ブラウザで http://127.0.0.1:3000 を開く / curl 確認\ncurl -sI http://127.0.0.1:3000 | head -n 5\n\n# 停止: docker stop juice",
    readingGuide: [
      { cmd: "docker run ... -p 127.0.0.1:3000:3000", why: "脆弱な検証アプリを誤って同じ Wi-Fi 内の他端末へ公開しないよう、ループバックアドレス（127.0.0.1）に限定してバインドするためです。", read: "`-p 3000:3000` だけだと `0.0.0.0` で待ち受けてしまい危険です。起動後に `ss -tulpn`（Mac は `lsof`）で `127.0.0.1:3000` になっているか確認する癖をつけます。" },
      { cmd: "curl -sI http://127.0.0.1:3000", why: "Web アプリがクリックジャッキング対策や XSS 緩和ヘッダを返しているか、サーバー情報が漏れすぎていないかを確認します。", read: "`HTTP/1.1 200 OK` に続く `X-Frame-Options`、`Content-Security-Policy`、`Access-Control-Allow-Origin` などの有無をチェックします。" }
    ],
    next: "Web アプリの脆弱性を突いてシェルを取られた後、「コンテナや Linux 権限の壁」がどう効くかを検証する Ch.4 へ進みます。",
    guideId: "juiceshop",
    puzzle: {
      question: "OWASP Juice Shop を Docker で起動する際、同じ LAN 内の他端末からアクセスできないよう `-p` オプションで指定すべきローカル限定 IP アドレスを答えてください。",
      hint: "`-p X.X.X.X:3000:3000` の IP 部分です（ループバックアドレス）。",
      placeholder: "例: 0.0.0.0",
      answers: ["127.0.0.1"]
    }
  },
  {
    chapter: 4,
    title: "侵入後の境界線：Linux 権限昇格とコンテナ分離",
    mitreTag: "ATT&CK: T1548.001 (Setuid and Setgid) / T1611 (Escape to Host)",
    why: "Web アプリが突破されても、OS やコンテナが最小権限で分離されていれば被害を封じ込められます。逆に設定が甘いとホスト全体が危険に晒されます。",
    story: "Ch.2 で見つけた SUID や `sudo -l` の設定ミスが、どのように特権奪取に繋がるかを GTFOBins で確認します。さらに Docker の `--cap-drop=ALL` や `--read-only` を使い、侵入されても何も書き換えられないコンテナ境界を作ります。",
    commands: "# 1. 通常コンテナ（デフォルトroot）と最小権限コンテナの違いを比較\ndocker run --rm alpine:latest id\n\n# 2. ケーパビリティ全剥奪・読み取り専用・非rootでの安全な実行\ndocker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --user 1000:1000 alpine:latest id",
    macCommands: "# Mac 上の Docker Desktop でコンテナ境界を比較\ndocker run --rm alpine:latest id\n\n# ケーパビリティ全剥奪・読み取り専用・非root実行\ndocker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --user 1000:1000 alpine:latest id",
    readingGuide: [
      { cmd: "id / --cap-drop=ALL --read-only --user 1000:1000", why: "コンテナはホスト OS とカーネルを共有しているため、コンテナ内が root のままだと突破された際の被害範囲が広がります。最小権限の境界を体感するのが狙いです。", read: "通常起動では `uid=0(root)` と出ますが、ハードニング後は `uid=1000 gid=1000` に変わります。また `--read-only` ではマルウェアのファイル書き換えが `Read-only file system` でブロックされます。" }
    ],
    next: "ここまでの Ch.1〜4 が「攻撃と境界の理解」です。Ch.5 からは一転して「これらの痕跡を検知して止める防御側（Blue Team）」に回ります。",
    guideId: "docker_sec",
    puzzle: {
      question: "Docker コンテナからすべての Linux ケーパビリティ（特権）を剥奪して最小権限で動かすためのオプションを `--cap-drop=...` の形式で答えてください。",
      hint: "上の「3. 実演コマンド」2つ目の `docker run` 行に含まれています。",
      placeholder: "--cap-drop=...",
      answers: ["--cap-drop=all"]
    }
  },
  {
    chapter: 5,
    title: "防御と CLI SIEM：攻撃の痕跡を jq と Suricata で暴く",
    mitreTag: "ATT&CK: T1190 + T1110 検知 (Suricata / jq 相関分析)",
    why: "Ch.1〜4 で起きた通信・ログイン失敗・SQLi/XSS 試行は、必ずログやパケットに痕跡を残します。重い SIEM なしでも CLI だけで即座に検知できる力を身につけます。",
    story: "サンプルの Suricata 検知ログ `lab/samples/sample_eve.json` を擬似 SIEM データに見立て、`jq` でアラートを抽出・集計します。さらに Ch.1 の `.pcap` に `lab/samples/local.rules` を当ててオフライン IDS 検査を実行します。",
    commands: "# 1. jq で擬似SIEMログ (sample_eve.json) からアラートだけ抽出\njq -r 'select(.event_type==\"alert\") | [.timestamp, .src_ip, .alert.signature] | @tsv' ./lab/samples/sample_eve.json\n\n# 2. Suricata ルールの構文確認・オフライン検査 (Ch.1のpcapがある場合)\nmkdir -p /tmp/suri_logs\nsuricata -T -S ./lab/samples/local.rules || true",
    macCommands: "# 1. Mac で jq (未導入なら brew install jq) を使って擬似SIEMログを抽出\ncd /Users/echo/cybersecurity-roadmap-dashboard\njq -r 'select(.event_type==\"alert\") | [.timestamp, .src_ip, .alert.signature] | @tsv' ./lab/samples/sample_eve.json\n\n# 2. macOS 統合ログ確認 (Linux の journalctl 相当)\nlog show --predicate 'process == \"sshd\"' --last 10m | head -n 20\n\n# 3. Suricata ルール定義の中身確認\ncat ./lab/samples/local.rules",
    readingGuide: [
      { cmd: "jq -r 'select(.event_type==\"alert\") | ...' sample_eve.json", why: "実際の監視ログは大量の正常通信（`http` 等）に埋もれています。SIEM の裏側で行われている「アラートイベントの抽出と相関分析」を CLI で理解するのが目的です。", read: "出力は `時刻 / 送信元IP / 検知名` のタブ区切りです。同じ `src_ip`（例: `203.0.113.45`）が SQLi と SSH 攻撃の両方に出ていれば「同一攻撃者による多段階攻撃」と判断できます。" },
      { cmd: "suricata -T -S ./lab/samples/local.rules", why: "本番投入前に IDS ルールの構文ミスや sid 重複がないかを検証（`-T` テストモード）するためです。", read: "`Configuration provided was successfully loaded` が出ればルール構文は正常です。" }
    ],
    next: "事後検知だけでなく、「そもそも Ch.3〜4 の脆弱なイメージや設定を本番に出さない」仕組みを作る Ch.6（DevSecOps）へ進みます。",
    guideId: "wazuh",
    puzzle: {
      question: "`./lab/samples/local.rules` を確認し、`UNION SELECT` を検知する 2 つ目の Suricata ルールに設定されている `sid` 番号（数字）を答えてください。",
      hint: "`cat ./lab/samples/local.rules` を実行して `sid:` の後ろの数字を確認しましょう。",
      placeholder: "7桁の数字",
      answers: ["1000002"]
    }
  },
  {
    chapter: 6,
    title: "未然防止の自動化：Trivy による脆弱性と設定ミス検査",
    mitreTag: "ATT&CK: T1552.001 (Credentials In Files) / Shift-Left 防御",
    why: "運用中の監視（Ch.5）だけでは人的コストが増大します。コードやコンテナをビルドする段階で自動検査（Shift Left）する設計が不可欠です。",
    story: "自分のワークスペースと Docker イメージに対して Aqua Trivy を実行し、既知の CVE や Dockerfile の設定ミス、誤って混入したシークレットを自動検出します。これで従来の Web/Linux インフラの攻防が一通り繋がります。",
    commands: "# 1. 軽量イメージの脆弱性をスキャン\ntrivy image --severity HIGH,CRITICAL alpine:latest\n\n# 2. カレントリポジトリ内の設定ミスとシークレット混入を検査\ntrivy fs --scanners misconfig,secret .",
    macCommands: "# 1. Homebrew で Trivy を導入して Mac から直接スキャン\nbrew install trivy\ntrivy image --severity HIGH,CRITICAL alpine:latest\n\n# 2. リポジトリ内の設定ミス・シークレット混入を検査\ncd /Users/echo/cybersecurity-roadmap-dashboard\ntrivy fs --scanners misconfig,secret .",
    readingGuide: [
      { cmd: "trivy image / trivy fs --scanners misconfig,secret .", why: "稼働後の検知（Ch.5）だけでなく、デプロイ前に「既知の脆弱性（CVE）」「危険な設定（root実行等）」「APIキー誤コミット」を自動で弾くためです。", read: "`Total: X (HIGH: Y, CRITICAL: Z)` の件数と、表の `Fixed Version` 列を見ます。修正版が記載されていればアップデートで解消可能です。`0` 件ならクリーンです。" }
    ],
    next: "インフラと Web の攻防を繋いだら、最後の総仕上げとして「現代のシステムに AI（LLM/エージェント）を組み込んだ場合の新規リスクと防御」を扱う Ch.7〜8 へ進みます。",
    guideId: "trivy",
    puzzle: {
      question: "Trivy でカレントディレクトリ内の「設定ミス」と「シークレット混入」の両方を同時検査する際、`--scanners` オプションに指定する値を答えてください。",
      hint: "上のコマンド `trivy fs --scanners ... .` を確認しましょう。",
      placeholder: "xxx,yyy",
      answers: ["misconfig,secret", "secret,misconfig"]
    }
  },
  {
    chapter: 7,
    title: "AI Red Team：自然言語が攻撃経路になる世界",
    mitreTag: "MITRE ATLAS: AML.T0051 (LLM Prompt Injection) / AML.T0054 (Jailbreak)",
    why: "従来の SQLi（Ch.3）は「SQL 構文」への注入でしたが、LLM アプリでは「自然言語」そのものが指示とデータの境界を壊します。",
    story: "私たちが守ってきたシステムに LLM エージェント（Ch.1〜6 のツールを操作できる AI）を追加した場面を想像してください。プロンプトインジェクションでエージェントの権限（Excessive Agency）を悪用する手口を、OWASP LLM Top 10 と Garak で検証します。",
    commands: "# 1. Garak の導入確認（ローカル Ollama がある場合のテスト例）\n# pip install -U garak\n# garak --model_type ollama --model_name llama3.2 --probes encoding\n\n# まずはブラウザで Lakera Gandalf (Theme 7ガイド) に挑戦して多層防御の突破を体感しましょう",
    macCommands: "# 1. Mac (Apple Silicon等) で Ollama を起動し、Python 仮想環境から Garak を実行\n# brew install --cask ollama\npython3 -m venv ~/sec_venv && source ~/sec_venv/bin/activate\npip install -U garak\ngarak --model_type ollama --model_name llama3.2 --probes encoding",
    readingGuide: [
      { cmd: "garak --model_type ollama --probes encoding", why: "手動で数パターン試すだけでなく、既知のジェイルブレイクや難読化（Base64/Hex等）を自動網羅して LLM の防御漏れを定量評価するためです。", read: "出力レポートの各プローブにおける `PASS / FAIL` 率を見ます。FAIL が多いカテゴリがそのまま「追加すべきガードレール」の優先度になります。" }
    ],
    next: "AI への攻撃手法を体感したら、最終章 Ch.8 で「AI を使って Blue Team の検知を強化し、同時に AI 自体を Guardrails で守る」構成を完成させます。",
    guideId: "owasp_llm",
    puzzle: {
      question: "AI エージェントに不要なシェル実行や DB 更新権限を与えてしまい、プロンプトインジェクション時の被害が拡大する OWASP LLM Top 10 のリスク名（英語 2 語）を答えてください。",
      hint: "Excessive ...（過剰な権限）という意味の英語です。",
      placeholder: "英語2語",
      answers: ["excessive agency"]
    }
  },
  {
    chapter: 8,
    title: "AI Blue Team：Sigma 検知ルール作成と ATT&CK / ATLAS 連携",
    mitreTag: "ATT&CK T1059.004 / T1003.008 ＋ ATLAS AML.T0051 (Sigma 検知)",
    why: "AI を攻め（Ch.7）に使うだけでなく、従来脅威（ATT&CK）と AI 脅威（ATLAS）の両方を共通 YAML 仕様「Sigma」で検知ルール化し、`sigma-cli` とログ照合で誤検知ゼロを検証してコースを完結させます。",
    story: "サンプルルール `lab/samples/sigma_curl_bash.yml` を `sigma check` で構文検証したあと、自分で Sigma ルール（YAML）を書き、`python3 ./lab/sigma_eval.py` または下のブラウザ内「Sigma ルール作成スタジオ」で攻撃検知率 100%・誤検知 0 件を目指します。",
    commands: "# 1. sigma-cli で既存サンプルの構文を検証\nsigma check ./lab/samples/sigma_curl_bash.yml\n\n# 2. 自分の Sigma ルールを作成して ATT&CK (m1) / ATLAS (m3) ログに照合\ncat <<'EOF' > /tmp/my_rule.yml\ntitle: Detect Curl Pipe to Shell\nlogsource:\n  product: linux\n  category: process_creation\ntags:\n  - attack.execution\n  - attack.t1059.004\ndetection:\n  selection:\n    Image|endswith: '/curl'\n    CommandLine|contains:\n      - '| bash'\n      - '| sh'\n  condition: selection\nlevel: high\nEOF\nsigma check /tmp/my_rule.yml && python3 ./lab/sigma_eval.py --mission m1 /tmp/my_rule.yml",
    macCommands: "# 1. Mac の Python 仮想環境で sigma-cli / PyYAML を準備\nsource ~/sec_venv/bin/activate 2>/dev/null || (python3 -m venv ~/sec_venv && source ~/sec_venv/bin/activate)\npip install -U sigma-cli pyyaml\n\n# 2. サンプル構文チェック & 自分のルールでログ照合テスト\ncd /Users/echo/cybersecurity-roadmap-dashboard\nsigma check ./lab/samples/sigma_curl_bash.yml\npython3 ./lab/sigma_eval.py --mission m1 ./lab/samples/sigma_curl_bash.yml",
    readingGuide: [
      { cmd: "sigma check <rule.yml> && python3 ./lab/sigma_eval.py --mission m1 <rule.yml>", why: "Sigma ルールは構文が正しい（sigma check 通過）だけでは不十分で、実ログに対して「攻撃を見逃さず、正常コマンドを誤検知しないか」を必ず検証する必要があるためです。", read: "`PASS (攻撃を検知)` / `PASS (正常を除外)` が全件揃い、`[MISSION CLEAR]` が出れば合格です。`tags:` に ATT&CK (`attack.t1059.004`) や ATLAS (`atlas.t0051`) を付けることで、どの脅威を塞いでいるかも追跡できます。" }
    ],
    next: "全 8 章の一貫ストーリーは完了です！下の「Sigma ルール作成スタジオ」や 4 択クイズを使って、ATT&CK / ATLAS / Sigma の感覚を定着させてください。",
    guideId: "sigmahq",
    puzzle: {
      question: "上の手順（または下の「Sigma ルール作成スタジオ」）で Mission 1〜3 のいずれかをクリアして表示される解答コード（例: `SIGMA-ATTACK-T1059`）、または `sigma_curl_bash.yml` の `id` 先頭 8 文字を答えてください。",
      hint: "`python3 ./lab/sigma_eval.py --mission m1 /tmp/my_rule.yml` を実行すると `[MISSION CLEAR]` と一緒に解答コードが表示されます。",
      placeholder: "SIGMA-ATTACK-T1059 など",
      answers: ["7a1b2c3d", "sigma-attack-t1059", "sigma-attack-t1003", "sigma-atlas-t0051"]
    }
  }
];
