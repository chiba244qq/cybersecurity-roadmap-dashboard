# Cyber Security Linux Lab (Google Cloud Shell)

Google Cloud Shell へようこそ！この環境は Debian ベースの Linux ターミナル（ホームディレクトリ 5GB 永続）と Docker が標準で搭載されています。

> **重要（利用規約と安全ルール）**:
> ポートスキャンや脆弱性検証は、必ずこの Cloud Shell 内のローカルファイル（`./lab/samples/`）またはローカルコンテナ（`127.0.0.1`）に対してのみ実行してください。外部ネットワークへのスキャン等は規約違反となるため禁止されています。

---

## 1. サンプルデータの確認（すぐ試せます）

`jq` や `grep`、`awk` は標準で使える場合が多いため、まずはそのまま Ch.2 / Ch.5 の演習を実行できます。

```bash
# Ch.2: 認証ログから失敗IPを抽出
grep "Failed password" ./lab/samples/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr

# Ch.5: 擬似SIEMログ (sample_eve.json) のアラート抽出
jq -r 'select(.event_type=="alert") | [.timestamp, .src_ip, .alert.signature] | @tsv' ./lab/samples/sample_eve.json
```

## 2. 追加ツールの導入（$HOME 配下へ永続インストール）

Cloud Shell は再接続すると `apt` パッケージがリセットされるため、`~/.local/bin` や `~/sec_venv` にツールを入れると次回以降も残ります。

```bash
# Python 仮想環境に sigma-cli を導入
python3 -m venv ~/sec_venv
source ~/sec_venv/bin/activate
pip install -U sigma-cli

# Ch.8: Sigma ルールの構文チェック
sigma check ./lab/samples/sigma_curl_bash.yml
```

## 3. Trivy の導入（$HOME/.local/bin）

```bash
mkdir -p ~/.local/bin
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b ~/.local/bin
export PATH="$HOME/.local/bin:$PATH"

# Ch.6: リポジトリ内の設定ミス・シークレット検査
trivy fs --scanners misconfig,secret .
```
