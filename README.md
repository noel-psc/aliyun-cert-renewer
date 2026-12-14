# aliyun-cert-renewer · 阿里云证书自动续期函数

在阿里云函数计算（FC）运行，用 Let's Encrypt DNS-01 签发单域名或通配符证书。一张证书可覆盖多个部署目标。函数每次只处理清单中的一张证书，用公网 TLS 验证每个目标。业务站点不需要签发权限。

**已有证书先迁移状态，不要运行空状态的 `bootstrap`。** 新证书先手动测试。正式签发、OSS 直接换证和 CAS 部署任务是三种不同的授权。不要给函数开放 HTTP 触发器，不要配置长期 AccessKey、调试日志、请求抓包或带请求内容的链路追踪。

## 构建与运行

在仓库根目录运行 `make check package`，需要 Go 1.27、make、zip 和 unzip。`dist/staging.zip` 只连接测试 CA，不含正式部署入口；`dist/production.zip` 用 `production` 构建标签生成。每个包只有根目录可执行文件 `main`，不含配置、证书或账户。分别上传到两个 Linux x86-64、Go 1.x 的 FC 事件函数，处理程序填 `main`。开启公网出站，超时 900 秒，最大实例数和单实例并发均设为 1。每份状态同时只允许一个生产版本写入；不要并行运行新旧函数。

函数只从 FC 上下文取临时角色凭证。两套函数用不同角色，分开授权账户对象。ACME 账户密钥只放在私有基础设施桶，开启阻止公共访问，禁止业务角色读写，不绑定公开域名。账户桶不要启用或暂停版本控制，避免 `x-oss-forbid-overwrite` 失效。账户对象首次签发时写入，要求私有 ACL、服务端 AES256 加密和禁止覆盖；后续复用同一把 P-256 账户密钥。账户损坏或拒绝访问时停止。证书每次签发都生成新的 RSA 密钥，正式证书和密钥只上传 CAS，函数不把证书私钥写入文件、数据库、配置或续期状态。

续期状态不含私钥，可以与账户共用一个基础设施桶，分别存放在 `cert-renewal/` 和 `acme/`。也可以沿用原资源桶中的状态对象，按完整对象路径授权。两类对象都不要配置生命周期过期，禁止业务角色改写状态。

## 受信配置

在 FC 环境变量 `CERT_CONFIG` 填入 JSON。下面是共用基础设施桶的示例，替换桶名、地域、验证区和域名；程序没有默认域名。同一桶的地域必须一致，`account` 不能指向部署桶。同地域 OSS 使用内网端点，跨地域使用 HTTPS 公网端点。

```json
{
  "account": {"bucket":"infra-example","region":"cn-shanghai"},
  "state": {"bucket":"infra-example","region":"cn-shanghai"},
  "certificates": [
    {
      "name":"resources", "domain":"*.files.example.org",
      "zone":"validation.example.org", "mode":"notify",
      "targets":[
        {"host":"media.files.example.org","bucket":"media-example","region":"cn-shanghai"},
        {"host":"assets.files.example.org","bucket":"assets-example","region":"cn-hangzhou"}
      ]
    },
    {
      "name":"edge", "domain":"cdn.example.net",
      "zone":"validation.example.net", "rr":"cdn", "mode":"bootstrap",
      "targets":[{"host":"cdn.example.net"}]
    }
  ]
}
```

- `name` 是稳定的小写标识，使用字母、数字和中间连字符，不要改名或挪给其他域名。状态路径为 `cert-renewal/<name>.json`。一个目标域名只交给一张证书。通配符只覆盖下一层，不包含根域名。每个目标必须是完整域名，不带通配符、协议或端口。
- 将 `_acme-challenge.files.example.org` 的 CNAME 委托给 `validation.example.org`（默认 `rr` 为 `@`），将 `_acme-challenge.cdn.example.net` 委托给 `cdn.validation.example.net`。这些区域须已在云解析启用。函数只删本次新增的 TXT；若被强制中断，人工核对残留记录。CA 已有有效授权时会跳过 TXT。
- `mode` 优先于环境变量 `CERT_MODE`。不写 `mode` 时必须显式设置 `CERT_MODE`。测试函数可省略 `state` 和 `mode`。

## 接管已有证书

1. 暂停旧定时触发器，等旧调用结束，备份原状态对象。在控制台核对 CAS 数字编号、到期时间、已绑定域名及线上证书 SHA-256 指纹。确认旧任务没有在执行。
2. 若原文件为 `cert-renewal/camp.json`，设 `name` 为 `camp`。原地接管时，`state` 填原资源桶及其地域，只授权新函数读写该对象，无须复制。若希望新函数不接触原资源桶，将原对象**复制而非移动**到基础设施桶，路径不变，并核对两份对象字节一致。不要清空 `Attempt`、`Submitted`、`Attempts` 或 `Job`。
3. 填原证书的域名、验证区及全部实际目标。将 `legacyId` 设为原状态中核实过的 `ID`（JSON 数字），`mode` 设为 `notify`。原状态没有 `Domain`，每次读取都需要 `legacyId` 校验，直至首次成功写入带 `Domain` 的新状态；可保留 `legacyId`，它还能阻止误删状态后重新初始化。旧函数没有持久化的 ACME 账户，下次实际续签才会创建账户。无需导出 CAS 私钥。
4. 核对 `RenewAt`。**生产调用不是演练**：到达该时间就会续签，即使模式是 `notify`。未到期时手动调用 `{"certificate":"camp"}`，确认 `verified`、编号和到期时间一致，再开启新定时器及错误告警。核实后再单独评估自动部署。
5. 回退时先停新触发器。若新函数已续签或提交部署，先核对 CAS、目标、当前状态和备份，不能直接恢复旧快照重复签发。切换失败时保留旧证书，必要时人工重新绑定仍有效的旧证书。

## 新证书与定时器

读并接受[测试目录](https://acme-staging-v02.api.letsencrypt.org/directory)中 `meta.termsOfService` 后，手动调用测试函数：`{"certificate":"edge","agreeStagingTerms":true}`。`staging-ok` 仅表示测试签发通过。测试函数不设置定时器。

读并接受[正式目录](https://acme-v02.api.letsencrypt.org/directory)的条款后，生产函数设 `ACME_ACCEPT_TERMS=yes`。使用 `bootstrap` 手动调用 `{"certificate":"edge"}`。只有清单恰好一项时，手动事件可用 `{}`。`manual-bind` 表示 CAS 已上传，需要人工绑定。再次调用，`verified` 表示所有配置域名都通过公网 TLS 校验且叶证书指纹一致。

首次核验后切换为下列模式之一。为每张证书设置独立的[定时触发器](https://help.aliyun.com/zh/functioncompute/time-triggers)，每天错开至少一个函数超时窗口，触发消息只填标识，例如 `resources` 或 `edge`，不是 JSON。FC 事件示例：`{"triggerName":"renew-edge","triggerTime":"2026-12-14T04:00:00Z","payload":"edge"}`。不要同时传 `certificate` 和 `payload`。事件不能修改域名、模式、桶或角色。仅受信管理员可手动调用或改配置。

| 模式 | 行为和额外授权 |
| --- | --- |
| `notify` | 只续签和上传。未匹配的域名返回函数错误，需配置 FC 执行失败告警并人工绑定。 |
| `auto` | CAS 云产品部署。每个目标填 `resourceId`，证书填 `contactId`，均为数字字符串。单证书可沿用按目标顺序排列的 `CAS_RESOURCE_IDS`（逗号分隔）和 `CAS_CONTACT_ID`。仅为未匹配目标各创建一个任务并将状态更新为 `pending`。须事先确认产品支持范围、账号级授权和可能按任务或资源扣费的规则。 |
| `oss` | 仅用于已绑定完整域名及证书的普通 OSS 桶。每个目标必填 `bucket` 和 `region`。核对 CAS 标识、OSS 实际绑定、公网 TLS。旧标识来自已确认的目标状态或上次签发的 CAS 编号；没有历史时才使用目标中手工核实过的 `previousCertId`（完整标识）。缺失、与预期不符或域名停用时不写。只提交确切域名、新 `CertId`、`PreviousCertId` 和 `Force=false`，不创建 CAS 部署任务。 |

剩余有效期降至三分之一时续签。先保存签发尝试时间，36 小时内不重复申请；CAS 上传或状态写入异常时，先查 CAS 和状态，不要删除状态重试。`pending` 不是成功。下次调用逐个核验，失败目标不阻止其他目标；状态无法保存时停止。部署超过一小时仍未验证会报错，48 小时后才允许再次提交，每个目标每张证书自动部署最多尝试三次。已有 CAS 任务但未确认启动时，下次只重试启动同一任务。OSS 已指向新编号时只等待 TLS 通过，不重复提交。异常变更、权限不足或超过次数时改用 `notify`，人工检查再绑定。

## 手动提前换证

仅在确认需要真实换证时使用。停用定时器，保持最大实例数和并发度为 1，先以 `oss` 模式执行普通事件并确认 `verified`。备份状态并保留旧证书。受信管理员可手动提交 `{"certificate":"resources","rotateFrom":12345}`，数字使用当前 CAS 证书 ID。函数重新核对所有绑定与公网指纹，在申请前记录本次尝试。超时或失败时不要删状态、不要再次下单；查 CAS 及各域名实际状态。之后只用普通事件核验，直至新编号返回 `verified`。若绑定失败，按需在 OSS 控制台手动绑定，或回退到保留的旧证书并停用自动更新。此操作会消耗正式签发配额，不能用作常规定时事件。

直接绑定明确被拒且已修正授权、旧绑定仍在时（含三次自动尝试耗尽后），停用定时器、串行执行 `{"certificate":"resources","retryBinding":{"certId":67890,"afterAttempt":1}}`，填写已上传的新证书编号和已尝试次数。此事件不签发；仅在绑定与记录一致、次数匹配时跳过 48 小时等待。已更新的目标只核验。不要删除状态或盲目递增次数。排查时提供 HTTP、Code、EC、Action 和 RequestId，不提供凭据或响应原文。

## 最小权限与验证范围

- 测试和生产各自只授予验证区的 `alidns:AddDomainRecord`、`alidns:DeleteDomainRecord`，账户桶相应对象 `acme/staging.der` 或 `acme/production.der` 的 `oss:GetObject`、`oss:PutObject`，按账户桶策略核对私有 ACL 设置权限。不要开放对象列表、删除权限或业务数据权限。
- 正式角色另需 `state` 所指桶中各 `cert-renewal/<name>.json` 的 `oss:GetObject`、`oss:PutObject` 和 `yundun-cert:UploadUserCertificate`。沿用资源桶时不要给整个桶或业务目录授权。`auto` 另需 `yundun-cert:CreateDeploymentJob`、`yundun-cert:UpdateDeploymentJobStatus`。不使用的模式不要授权。
- `oss` 另需指定目标桶的 [oss:ListCname](https://www.alibabacloud.com/help/en/oss/developer-reference/listcname)、[oss:PutCname](https://www.alibabacloud.com/help/en/oss/developer-reference/putcname) 和账号级 [yundun-cert:GetCertificateDetail](https://www.alibabacloud.com/help/en/ssl-certificate/developer-reference/api-cas-2020-04-07-getcertificatedetail)。后者只查询元数据，`CertIdentifier` 中的地域是证书站点标识，不能用部署桶地域拼接。桶级 CNAME 权限可影响桶内其他域名，务必控制角色和函数配置权限。
- 只传证书编号也不代表免除私钥读取权限。实际换证时，OSS 先后要求 `yundun-cert:DescribeSSLCertificatePrivateKey` 和 `yundun-cert:DescribeSSLCertificatePublicKeyDetail`。该环境授权后完成了两个域名的换证和公网指纹核验。[PutCname 权限说明](https://help.aliyun.com/zh/oss/developer-reference/putcname)列出的名称和依赖与实际返回可能有差异；按 `AccessDenied` 中的 `Action` 核对，不要直接授予管理权限。账号级私钥读取权限可能影响其他项目，只应交给受控的独立执行角色。不能接受该范围时，使用 `notify` 手动绑定。实际费用以账单为准。

## 独立监控

在 GitHub Actions 仓库变量 `TLS_HOSTS` 中按顺序填写公网域名，每行一个，不含协议和路径。变量不是密钥。`TLS expiry` 每天 UTC 01:00（北京时间 09:00）运行，也可手动触发。日志按序号报告各站点。清单为空、连接失败、信任链或域名校验失败、叶证书剩余不超过 14 天，均会使任务失败。它不检查 HTTP 状态码，也不调用云函数。请在 GitHub 个人通知设置中开启 Actions 失败邮件，并确认邮箱可接收。

## 许可证

[MIT](LICENSE)
