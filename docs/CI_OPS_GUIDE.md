# CI/CD 远程操作指引 — FTS Secure Coding Platform

## 概述

本项目使用 **GitHub Actions + CodeQL** 实现全远程 CI/CD 安全卡点。所有代码扫描在 GitHub 云端执行，无需本地安装 CodeQL。

## 仓库信息

- **GitHub**: https://github.com/CheneyChenStar/secure-coding-fts
- **CI 状态**: [![Security Code Scan - CodeQL](https://github.com/CheneyChenStar/secure-coding-fts/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/CheneyChenStar/secure-coding-fts/actions/workflows/codeql-analysis.yml)

---

## 一、CI 触发机制

### 自动触发

| 事件 | 触发条件 | 说明 |
|------|---------|------|
| **Push** | `main` / `develop` 分支 | 每次 push 自动扫描 |
| **Pull Request** | 目标为 `main` | PR 合并前强制扫描 |
| **Schedule** | 每周一 9:37 (UTC+8) | 定期全量扫描 |

### 跳过扫描的文件变更

修改以下路径不会触发 CI：
- `docs/**`
- `README.md`

---

## 二、CI 工作流详解

### workflow 1: `codeql-analysis.yml` — 代码安全扫描

**Job 1: CodeQL Analysis**
- 检出代码 (fetch-depth: 0 获取完整历史)
- 初始化 CodeQL (`security-extended` + `security-and-quality` 查询套件)
- 编译项目 (`make build`)
- 执行分析并上传 SARIF 结果到 GitHub Security 面板

**Job 2: Policy Check** (仅 PR 时执行)
- 解析 SARIF 结果
- 统计 error / warning / note 级别漏洞数量
- **Critical (error): 阻断 Pipeline**，必须修复
- **High (warning): 通知 + 需审批**
- **Medium/Low (note): 仅报告**

### workflow 2: `suppression-audit.yml` — 抑制注释审计

- 扫描 `src/` 和 `include/` 中是否存在 `lgtm[` 抑制注释
- 检测 `.lgtm.yml` 文件变更
- 发现抑制操作 → **阻断 Pipeline**
- 合法误报需提 Issue 经安全团队审批

---

## 三、扫描策略速查

| 严重级别 | CI 行为 | 涉及的漏洞类型 |
|---------|--------|--------------|
| **error** (阻断) | ❌ Fail Pipeline | CWE-120, CWE-78, CWE-798, CWE-416, CWE-415 |
| **warning** (需审批) | ⚠️ PR Comment | CWE-134, CWE-190, CWE-22, CWE-338, CWE-367 |
| **note** (仅报告) | ℹ️ 不阻塞 | CWE-20, CWE-476 |

---

## 四、如何查看 CI 结果

### 方法 1: GitHub Actions 面板

```
https://github.com/CheneyChenStar/secure-coding-fts/actions
```

点击最近的 workflow run → 展开 `Policy Check` job → 查看输出日志。

### 方法 2: Security 面板

```
https://github.com/CheneyChenStar/secure-coding-fts/security/code-scanning
```

查看 CodeQL 发现的所有漏洞，按严重级别筛选。

### 方法 3: PR 页面

在 PR 的 Conversation 标签页中，CodeQL 结果会作为 Check 显示，直接点击查看详情。

### 方法 4: CLI 查询

```bash
# 查看最近运行
gh run list --repo CheneyChenStar/secure-coding-fts

# 查看特定运行详情
gh run view <RUN_ID> --repo CheneyChenStar/secure-coding-fts

# 查看 Code Scanning 告警
gh api /repos/CheneyChenStar/secure-coding-fts/code-scanning/alerts
```

---

## 五、常见操作场景

### 场景 1: 开发者提交代码 → 自动扫描

```bash
git checkout -b feature/my-change
# ... 修改代码 ...
git add src/
git commit -m "feat: my change"
git push -u origin feature/my-change

# 创建 PR
gh pr create --base main --title "My Change" --body "..."

# CI 自动运行 → 查看结果 → 按需修复 → 合并
```

### 场景 2: CI 被阻断 → 修复后重试

```
1. 查看 Actions 日志，定位具体漏洞
2. 参考 docs/VULNERABILITY_CATALOG.md 中的修复方式
3. 修复代码 → commit → push
4. CI 自动重新触发
```

### 场景 3: 学员提交培训任务

```bash
# 创建培训分支
git checkout -b trainee/$(whoami)/level1

# 标注漏洞后提交
git add vulnerable/
git commit -m "[Level 1] Security Review"
git push -u origin trainee/$(whoami)/level1

# 创建 PR (trainee 分支的 CI 仅报告，不阻断)
gh pr create --base main --title "[Level 1] Security Review — $(whoami)"
```

### 场景 4: 手动触发扫描

```
进入 Actions 页面 → 选择 "Security Code Scan - CodeQL" workflow
→ 点击 "Run workflow" → 选择分支 → 确认
```

### 场景 5: 合法误报处理

```
1. 不要直接在代码中加 lgtm[] 抑制注释
2. 提 Issue，标签选 "security-review"
3. 安全团队审批后，由管理员在 .github/codeql/codeql-config.yml 中配置排除
```

---

## 六、分支策略

| 分支类型 | CodeQL 策略 | 用途 |
|---------|-----------|------|
| `main` | **严格扫描 + 阻断** | 生产基线 |
| `develop` | **严格扫描 + 阻断** | 开发主线 |
| `trainee/*` | **扫描 + 仅报告** | 学员训练分支 |
| `feature/*` | 同目标分支 | 功能开发 |

---

## 七、CI 成本优化

- **免费额度**: GitHub 公共仓库无限使用 GitHub Actions
- **Cache**: CodeQL 自动缓存分析数据库，增量扫描
- **Path filtering**: `paths-ignore` 避免无关文件触发 CI
- **Cron 频率**: 每周一次全量扫描，避免高频浪费

---

## 八、本地验证 (可选)

虽然 CI 在 GitHub 远程运行，但如需本地验证：

```bash
# 本地编译 (验证代码可编译)
make build

# 安装 CodeQL CLI (macOS)
brew install codeql

# 本地扫描
make scan

# 查看结果
cat build/scan-results.sarif
```

---

## 九、CI 流程图

```
Developer Push ──→ GitHub Actions Trigger
                        │
                   ┌────▼────┐
                   │ Checkout │
                   └────┬────┘
                        │
                   ┌────▼────┐
                   │ CodeQL  │ ← 初始化 security-extended + security-and-quality
                   │  Init   │
                   └────┬────┘
                        │
                   ┌────▼────┐
                   │  make   │ ← 编译 C 项目
                   │  build  │
                   └────┬────┘
                        │
                   ┌────▼────┐
                   │ CodeQL  │ ← 分析并上传 SARIF
                   │ Analyze │
                   └────┬────┘
                        │
              ┌─────────▼─────────┐
              │  Policy Check     │ (仅 PR)
              │  ┌─────────────┐  │
              │  │ error > 0?  │──→ ❌ FAIL
              │  └─────────────┘  │
              │  ┌─────────────┐  │
              │  │ warn  > 0?  │──→ ⚠️  WARN
              │  └─────────────┘  │
              │  ┌─────────────┐  │
              │  │ else        │──→ ✅ PASS
              │  └─────────────┘  │
              └───────────────────┘
```
