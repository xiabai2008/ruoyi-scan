# v2.7.1 发版检查清单

> 基准：v2.7.0（tag `v2.7.0`）之后的 PATCH 版本。发布对象：`main` 分支自 `2f4dfb9` 之后的全部提交。
> 版本号：`2.7.1`（仓库体例为 `vMAJOR.MINOR.PATCH`）。

## 1. 版本位升级（2.7.0 → 2.7.1）

- [x] `config/settings.py` `VERSION = "2.7.1"`（版本基准位；仓库无 `config/settings.json`）
- [x] `pyproject.toml` `version = "2.7.1"`
- [x] `desktop/package.json` `"version": "2.7.1"`
- [x] `desktop/src-tauri/tauri.conf.json` `"version": "2.7.1"`
- [x] `desktop/src-tauri/Cargo.toml` `version = "2.7.1"`（`Cargo.lock` 中 `ruoyi-scan-desktop` 同步）
- [x] `CHANGELOG.md` 新增 `## [2.7.1] - 2027-01-01`，按仓库惯例保留空的 `[Unreleased]`
- [x] `release-notes/v2.7.1.md` 已定稿
- [x] `README.md` 版本与 wheel 示例更新为 2.7.1
- [x] `docs/api.md` MCP 握手示例版本号更新为 2.7.1
- [x] `python scripts/export_plugin_list.py` 重新生成 `docs/promo/ruoyi-scan-plugins.txt`（v2.7.1），`--check` 通过
- [x] `python scripts/check_version.py --tag v2.7.1` → 全部一致：2.7.1

## 2. 本地构建验证（release.md 步骤 1）

- [x] `python -m build` → `ruoyi_scan-2.7.1-py3-none-any.whl`（1,184,077 bytes）
- [x] `ruoyi_scan-2.7.1.tar.gz`（1,430,869 bytes）
- [x] SHA256（本机构建）：
  - `74005d33c55d3fb5ecdc6df79fbb6debc289fb539e9ae511bc65e2f0cf835555  ruoyi_scan-2.7.1-py3-none-any.whl`
  - `cc06554e9a295307e37bf9036a72963214b8ae163c5a0fd681d09b4e5fbc861d  ruoyi_scan-2.7.1.tar.gz`
- [x] 全新 venv 装 whl 后 `ruoyi-scan -V` → `ruoyi-scan 2.7.1`；`ruoyi-scan -h` 退出码 0
  （本机冒烟用 `venv --system-site-packages` + `pip install --no-deps`：只验证本包本身的
  安装与入口，`requests` 取自宿主 venv，不联网）
- 说明：本地 `dist` 与 CI 线上附件的 sha256 可能不同（归档内嵌时间戳 / 打包环境差异），
  以线上附件哈希为准；差异拆包比对结论见第 6 节。

## 3. 仓库门禁（本地）

- [x] `scripts/check_version.py --tag v2.7.1`
- [x] `scripts/export_plugin_list.py --check`（84 个插件 / 28 个 CVE）
- [x] `scripts/export_capability_levels.py --check`（47 项：已验证 18 / 实验性 27 / 仅代码 2）
- [x] `scripts/check_deps.py`（jsonschema 为唯一范围约束例外）
- [x] `mkdocs build --strict`（exit 0）

## 4. 上游 CI 核对（只读）

版本提交 `1e98492` 对应的上游 workflow：

- `Ruoyi-Scan CI` run `53002554659` → **success**
- `CodeQL` run `53002554714` → **success**
- `Docs Site` run `53002554728` → **success**
- `Scorecard` run `53002554719` → **success**

## 5. 桌面端产物

桌面端产物由 `desktop-release.yml` 在 tag 推送后于 GitHub Actions 的 windows runner 上构建
（本机没有 Tauri 签名私钥，打包时报 `A public key has been found, but no private key`，
因此 `.sig` / `latest.json` 必须由 CI 出，本机产物不得当作已签名资产）：

`Ruoyi-Scan_v2.7.1_x64-setup.exe`、`ruoyi-scan-desktop.exe`、`ruoyi-scan.exe`、
命令速查 / 使用指导 / 插件清单三个 txt、`checksums-desktop.txt`、`latest.json`、`version.json`。

## 6. 发布结果

### 提交与 tag

- [x] 版本提交 \`1e98492\`（六处版本位 + CHANGELOG \`[2.7.1]\` 段）；发版说明提交 \`b2e41b0\`；
      合进 main 的合并提交 \`df6e814\`
- [x] push \`origin/main\`（\`1e98492..df6e814\`，本地与远端一致）
- [x] 注解 tag \`v2.7.1\` → 提交 \`df6e814\`，已推送（\`git cat-file -t v2.7.1\` → \`tag\`）
- [x] tag 触发的 workflow 全部绿：
  - \`Ruoyi-Scan CI\` run \`53005746911\` → **success**（22 个作业，21 绿 1 skip）
  - \`Release\` run \`53005746761\` → **success**（版本闸门 / 构建 / SLSA attestation / 冒烟门禁 / PyPI 发布全绿）
  - \`Desktop Release\` run \`53005746797\` → **success**（CI 内 Tauri minisign 签名）
  - \`CodeQL\` run \`53005713026\` → **success**；\`Docs Site\` run \`53005713126\` → **success**；
    \`Scorecard\` run \`53005713120\` → **success**
- [x] 说明：main 分支 push 触发的 \`Ruoyi-Scan CI\` run \`53005713053\` 首跑在
      \`Unit & Regression (windows-latest, py3.12)\` 红过一次——
      \`tests/test_coverage_contract.py::test_task_snapshot_persists_coverage\` 的 15s 等待超时
      （同一提交的 tag CI 与桌面端构建并发抢占 runner 导致，属时序抖动，不是断言回归）；
      重跑（attempt 2）全绿，失败作业的下游 E2E 作业均已真实跑起来并通过；
      同提交的 tag CI 首跑即全绿。发布门禁取的是 tag CI 的绿灯结论。

### GitHub Release

- [x] https://github.com/xiabai2008/ruoyi-scan/releases/tag/v2.7.1（非草稿、非预发布）
- [x] 正文 = \`release-notes/v2.7.1.md\`（末尾附 GitHub 自动生成的 Full Changelog 链接）
- [x] 14 个资产：

  | 资产 | 字节 | sha256 |
  |---|---:|---|
  | \`ruoyi_scan-2.7.1-py3-none-any.whl\` | 1,183,992 | \`ff1d3eec12aa4437edcbd1bc81b49325295fe2ddbe91d0023b6fb0f5756f9542\` |
  | \`ruoyi_scan-2.7.1.tar.gz\` | 1,429,293 | \`b48275f700d7b03d6de327d6564abc69a25fb2fffea03043abffcef848c77ad5\` |
  | \`checksums.txt\` | 315 | 3 条（whl / sdist / nuclei 模板包） |
  | \`ruoyi-nuclei-templates-v2.7.1.zip\` | 7,008 | \`4cf26598f8534633f02e1439924bb4089df9e3bb5efefbf44805faa99d5b13ea\` |
  | \`Ruoyi-Scan_v2.7.1_x64-setup.exe\` | 126,954,205 | \`22c3d44bc4c77a5120414b5ca3ad431cd9a29a28d2dfa9f4b5a6215d946955b2\` |
  | \`Ruoyi-Scan_v2.7.1_x64-setup.exe.sig\` | 440 | \`efb2bb18a3a56c46d1495688cbb39665ba2c5ad36fadcf70f8551ddd963239a9\` |
  | \`ruoyi-scan-desktop.exe\` | 136,676,864 | \`7e5fa4b1cd354e5ded4d1b4ee48aac8b55c3a8e65f70e6510e119eefc2950e2b\` |
  | \`ruoyi-scan.exe\` | 119,343,801 | \`ff4abb436aa2e54256dc9ede433fbe82b90a5a5fcb8064a9866457d39f3ba72c\` |
  | \`ruoyi-scan-command-manual.txt\` | 37,071 | \`867b194bb55be688270fc955e2c0eba1d3d52440e4094362fc78f78ad029cf33\` |
  | \`ruoyi-scan-usage-guide.txt\` | 23,625 | \`dff00d292d111499f7a01d99f745f7b83c57e63aeabcc83b19c0fdd95a68b03f\` |
  | \`ruoyi-scan-plugins.txt\` | 34,066 | \`fcd5b40fbe982372fc5bdc19e51798138562f8b5fbf091f5dd1f3ac7019ed4ba\` |
  | \`checksums-desktop.txt\` | 814 | 9 条 |
  | \`latest.json\` | 5,815 | version=2.7.1 / tag=v2.7.1 / pub_date=2026-12-31T17:23:26Z |
  | \`version.json\` | 6,340 | version=2.7.1 / tag=v2.7.1 / pip=ruoyi-scan 2.7.1 |

- [x] \`latest.json\` / \`version.json\` 内记录的 sha256 与线上附件逐项一致
      （setup \`22c3d44b…\`、CLI \`ff4abb43…\`）

### PyPI

- [x] 已发布：https://pypi.org/pypi/ruoyi-scan/2.7.1/ —— \`info.version = 2.7.1\`，项目 latest 亦为 2.7.1
- [x] wheel：\`ruoyi_scan-2.7.1-py3-none-any.whl\`（1,183,992 bytes），
      upload_time \`2026-12-31T17:22:16Z\`，sha256 \`ff1d3eec…\`（与 Release 资产一致）
- [x] sdist：\`ruoyi_scan-2.7.1.tar.gz\`（1,429,293 bytes），
      upload_time \`2026-12-31T17:22:18Z\`，sha256 \`b48275f7…\`（与 Release 资产一致）
- [x] 发布通道：GitHub Actions OIDC Trusted Publishing（\`release.yml\` 的
      \`pypa/gh-action-pypi-publish@release/v1\` 步骤，\`Publish to PyPI\` 步骤 success）；
      仓库未配置 \`PYPI_API_TOKEN\`，本机无凭据参与

### 产物体检

- [x] 线上 14 个资产全部下载并按 \`checksums.txt\`（3 条）/ \`checksums-desktop.txt\`（9 条）校验 → 12/12 全部通过
- [x] 逐字节扫描 14 个线上资产：**0 命中真实密钥**（\`sk-\` / \`Bearer\` / \`AKIA\` / \`ghp_\` / \`AIza\` /
      PEM 私钥头 / JWT 形态）、**0 命中本机绝对路径**（\`D:\\HZR_PROJECTS\`、\`C:\\Users\\HZR\`）
- [x] 说明：本机 \`desktop/src-tauri/target/release\` 下的 2.7.1 未签名产物**未参与发布**；
      线上 exe / setup.exe 均由 CI 的 windows runner 构建，签名（\`.sig\`）由仓库 secret
      \`TAURI_SIGNING_PRIVATE_KEY\` 生成，本机无该私钥（打包报
      \`A public key has been found, but no private key\`），故未手工拼签名、未用本机产物冒充

### 本地 dist 与线上附件哈希差异

- [x] 本地构建：\`ruoyi_scan-2.7.1-py3-none-any.whl\` 1,184,077 bytes /
      \`74005d33…\`；\`ruoyi_scan-2.7.1.tar.gz\` 1,430,869 bytes / \`cc06554e…\`
- [x] 线上：wheel 1,183,992 bytes / \`ff1d3eec…\`；sdist 1,429,293 bytes / \`b48275f7…\`
- [x] 拆包逐文件比对结论：**内容等价**，差异只有换行符——

  | 包 | 文件总数 | 逐字节相同 | 仅 CRLF/LF 不同 | 实质内容差异 |
  |---|---:|---:|---:|---:|
  | whl | 259 | 257 | 1（\`METADATA\`） | 1（\`RECORD\` 记入 METADATA 的新摘要，属上一行的连带结果） |
  | sdist | 465 | 462 | 3（\`PKG-INFO\` ×2、\`setup.cfg\`） | 0 |

  差异文件全部是 setuptools 从 README 生成的元数据文件（Windows 侧生成时写成 CRLF，
  Linux 侧为 LF）；归一化换行后逐字节相等，**对外一律以线上附件的 sha256 为准**。