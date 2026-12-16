# AWSの一時認証情報を使う

`--attestation-type=aws`を指定すると、AWS SDKが取得した一時認証情報を使って、ZTSの`InstanceAWSProvider`へ証明書を要求する。EKSではIRSAの認証情報を利用できる。

## 準備

- AthenzドメインにAWSアカウントを紐付け、AWS用Providerからの証明書発行を許可する。
- Providerで使用するDNS suffixを許可する。既定値は`athenz.cloud`。
- PodのIAMロール、または切り替え先のIAMロールの名前を、Athenzサービス名と一致させる。例：`example.client`。
- PodからSTSとZTSへ接続できるようにする。ZTSの接続先にはHTTPSを使う。

サービス用IAMロールへ切り替える場合は、`AWS_SERVICE_ROLE_ARN`を指定する。PodのIAMロールにそのロールへの`sts:AssumeRole`を許可し、サービス用IAMロールの信頼ポリシーでもPodのIAMロールを許可する。

## 設定

EKSのSIAコンテナに設定する環境変数の例。

```yaml
env:
  - name: ATTESTATION_TYPE
    value: aws
  - name: ENDPOINT
    value: https://zts.example.com/zts/v1
  - name: ATHENZ_DOMAIN
    value: example
  - name: ATHENZ_SERVICE
    value: client
  - name: AWS_REGION
    value: us-west-2
  - name: POD_UID
    valueFrom:
      fieldRef:
        fieldPath: metadata.uid
```

`init`と`refresh`の両コンテナへ同じ設定を適用する。`init`で証明書を取得した後、同じディレクトリを共有する`refresh`を起動する。

```sh
athenz-sia --mode=init
athenz-sia --mode=refresh
```

この例から、次の値を組み立てる。

| 項目 | 値 |
|---|---|
| Athenzサービス | `example.client` |
| Provider | `example.us-west-2` |
| 証明書のCN | `example.client` |
| DNS SAN | `client.example.athenz.cloud` |
| SPIFFE URI | `spiffe://example/sa/client` |
| Instance ID URI | `athenz://instanceid/example.us-west-2/<Pod UID>` |
| 証明書 | `/var/lib/sia/certs/example.client.cert.pem` |
| 秘密鍵 | `/var/lib/sia/keys/example.client.key.pem` |
| 更新間隔 | 15分 |

更新間隔は、ZTSが発行する証明書の有効期間より短く設定する。アプリは更新後の証明書を再読み込む必要がある。

## 変更できる設定

| 環境変数 | オプション | 用途 |
|---|---|---|
| `ATTESTATION_TYPE` | `--attestation-type` | `aws`を指定。省略時は既存の`kubernetes`方式 |
| `ATHENZ_DOMAIN` | `--athenz-domain` | Athenzドメイン |
| `ATHENZ_SERVICE` | `--athenz-service` | サービス名。省略時は`SERVICEACCOUNT`を使用 |
| `AWS_REGION` | `--aws-region` | AWSリージョン。`AWS_REGION`がなければ`AWS_DEFAULT_REGION`を使用 |
| `AWS_SERVICE_ROLE_ARN` | `--aws-service-role-arn` | 切り替え先のサービス用IAMロール。省略時はSDKが取得した認証情報を使用 |
| `PROVIDER_SERVICE` | `--provider-service` | Provider名。省略時は`<ドメイン>.<リージョン>` |
| `DNS_SUFFIX` | `--dns-suffix` | DNS suffix。省略時はビルド時の既定値 |
| `KEY_FILE` / `CERT_FILE` | `--key` / `--cert` | 出力先の変更 |
| `REFRESH_INTERVAL` | `--refresh-interval` | 更新間隔の変更 |
| `SERVER_CA_CERT` | `--server-ca-cert` | ZTSのTLS接続で信頼するCAファイル |

IRSAの`AWS_ROLE_ARN`と`AWS_WEB_IDENTITY_TOKEN_FILE`は、AWS SDKが使用する。SIAの`SA_TOKEN_FILE`はAWS方式では使用しない。静的なアクセスキーだけでは利用できず、セッショントークンを含む一時認証情報が必要になる。

## ローカル確認

AWS SDKとZTSのHTTP通信をモックに置き換え、ダミー値で登録・更新、認証情報の再取得、AssumeRole、設定値の組み立てを確認する。

```sh
go test -race ./pkg/config ./pkg/certificate \
  -run 'TestAWS|TestIdentityConfig_derivedServiceCertConfig_CopperArgosMode_Subject' \
  -count=1 -timeout=60s
```

AWS認証データの形式は、[AthenzのAttestationData](https://github.com/AthenZ/athenz/blob/v1.12.50/libs/go/sia/aws/attestation/attestation.go)と[InstanceAWSProvider](https://github.com/AthenZ/athenz/blob/v1.12.50/libs/java/instance_provider/src/main/java/com/yahoo/athenz/instance/provider/impl/InstanceAWSProvider.java)に合わせている。
