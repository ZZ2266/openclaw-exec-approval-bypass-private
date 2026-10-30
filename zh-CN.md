# OpenClaw exec 审批绕过：safe builtin、legacy arithmetic 与 shell 语义差

> **私有协调披露草稿，请勿公开分享。**
>
> 作者：Zhou Qiuyue（`@ZZ2266`）  
> 报告：`GHSA-rp58-6f5f-3f95`（draft）  
> 分类：CWE-78，命令注入 / exec 策略绕过  
> 严重性：High  
> 修复提交：`3f34977399eb5538a0d4286a6d488283d7abf6b5`  
> CVE：截至本文写作时尚未分配

## 摘要

OpenClaw 的 exec 审批组件在 allowlist 模式下，把 POSIX `:` builtin 视为安全的、无需审批的命令。但 `:` 的参数仍然会先经过 shell expansion。攻击者可以构造一个参数，让 OpenClaw 在授权阶段只看到 `:` 和一个看似普通的动态参数，而 Bash 在执行阶段把其中的 ANSI-C 转义解码成 `$(...)`，再通过旧式算术展开 `$[...]` 触发命令替换。

结果是：原本应被 exec allowlist 或人工审批限制的命令，可以在没有 allowlist 条目、没有审批提示的情况下执行。漏洞位于 OpenClaw 的 exec 授权层与真实 shell 语义之间的差异，不是内存破坏漏洞。

## 1. Agent 到 Shell 的执行链

OpenClaw 的 exec 工具接收的是命令字符串，而不是已经解析好的 argv。典型路径如下：

```text
模型/agent 生成工具调用
  -> exec 工具收到 command 字符串
  -> 解析命令、识别动态参数和 shell wrapper
  -> 匹配 allowlist 或 safe builtin
  -> 根据 security + ask 决定放行、拒绝或等待审批
  -> 生成最终执行命令
  -> spawn `bash -lc <command>`
  -> Bash 执行 expansion 并运行命令
```

相关代码路径：

- `src/agents/bash-tools.exec-run.ts:203`：exec 工具入口。
- `src/agents/bash-tools.exec-run.ts:298-319`：解析 `security`、`ask` 和审批策略。
- `src/agents/bash-tools.exec-run.ts:558`：进入 `runExecProcess()`。
- `src/agents/bash-tools.exec-host-spawn.ts:18-48`：构造 shell argv 并启动进程。

关键点是：授权检查和最终执行使用的是同一条字符串，但解释这条字符串的“语义模型”不同。授权层是近似静态分析器，Bash 才是最终的语法和 expansion 解释器。

## 2. Allowlist、审批和 safe builtin

`security: "allowlist"` 表示只有 allowlist 命中的可执行文件，或者内部 safe builtin，才允许运行。`ask: "off"` 表示命中后不弹出人工审批，直接执行。

OpenClaw 在 `src/infra/exec-safe-builtins.ts:7-14` 维护一个封闭的 safe builtin 集合：

```ts
const DEFAULT_SAFE_BUILTINS = new Set([
  ":", "cd", "false", "pwd", "test", "true",
]);
```

分类逻辑在 `:35-51`：取 `argv[0]` 作为命令头；如果它在集合里，并且不是需要额外参数检查的 `test`/`[`，就返回安全。于是：

```bash
: "任意参数"
```

会被标记为 `safeBuiltins`，不需要显式 allowlist 条目。

这在 `:` 本身的语义上是有道理的：POSIX `:` 是空操作，不调用外部程序，不修改环境，只返回成功。但它不能阻止 shell 在调用 `:` 之前展开参数。

## 3. 关键 shell 语义

Shell 在执行命令前会先做 expansion。对于：

```bash
: "$(touch /tmp/x)"
```

执行顺序不是“先运行 `:`，再看参数”，而是：

```text
1. 展开参数，执行 $(touch /tmp/x)
2. 得到空参数
3. 最后调用 :（空操作）
```

因此，`:` 是安全的，不代表它的参数展开是安全的。`:`、`true`、`false` 这类命令如果允许任意参数，就会成为 shell expansion 的载体。

Bash 还提供了两种容易被静态分析遗漏的机制：

- `$'...'`：ANSI-C quoting，支持 `\x24`、`\44` 等数值转义。
- `$[...]`：旧式算术展开；数组下标表达式会被求值。

例如：

```bash
$'\x24\x28'   # 解码为 $(
$[1 + 2]      # 算术展开，结果为 3
```

## 4. 根因：三个假设的叠加

### 4.1 safe builtin 只看命令头

`isSafeBuiltinSegment()` 先看 `argv[0]`。当命令头是 `:` 时，非谓词 builtin 直接通过，不再做操作数级策略。

### 4.2 动态参数识别漏掉 `$[`

命令分析器会把 `$[...]` 识别成 `arithmetic_expansion`，并生成 `dynamic-argument` 风险。但 `src/infra/exec-authorization-risks.ts:62-66` 的匹配规则只覆盖 `$VAR`、`${...}`、`$(...)`、反引号、`<(...)` 等，漏掉了 `$[`：

```ts
risk.kind === "dynamic-argument" &&
/(?:\$[A-Za-z0-9_@*?#$!-]|\$\{|`|\$\(|[<>]\()/u.test(risk.text)
```

因此 `hasBlockingRisk()` 返回 `null`，这段命令没有进入阻断路径。

### 4.3 safe builtin 保留原始 shell 文本

`src/infra/exec-authorization-render.ts:138-147` 和 `:269-271` 对 `safeBuiltins` 保留原始命令，因为这些 builtin 必须留在 shell 中才有正确语义。于是危险结构被完整交给 Bash。

## 5. 触发链

前置条件：

1. 非 Windows 主机，使用 Bash 兼容 shell。
2. exec 策略为 `security: "allowlist"`，并且 `ask: "off"`，或者没有触发人工审批。
3. 攻击者能影响 agent 生成的命令，典型路径是提示词注入或不可信内容进入模型上下文。
4. 命令最终进入 Gateway exec 或 node-host `system.run` 的授权流程。

测试配置：

```ts
defaults: {
  security: "allowlist",
  ask: "off",
  askFallback: "deny",
}
```

无害复现命令：

```bash
: "$[ x[$'\x24\x28printf OC_ARITH_RCE >&2;printf 0\x29'] ]"
```

执行过程：

```text
1. 授权层看到 head = ":"，标记为 safe builtin。
2. 动态参数检查看到 $[...]，但正则漏掉 $[，未阻断。
3. ask: off，不创建审批请求。
4. render 保留原命令。
5. Bash 解码 $'...'：
   \x24\x28 -> $(
   \x29     -> )
6. 算术展开求值数组下标，执行重建出的命令替换。
7. printf 0 让下标得到合法值 0。
8. : 收到参数 0，什么也不做；但 OC_ARITH_RCE 已经写入 stderr。
```

在 Git Bash 上做无害验证时，跟踪结果类似：

```text
++ printf OC_ARITH_RCE
++ printf 0
++ : 0
```

这证明副作用发生在 `:` 被调用之前。

## 6. Payload 构造

| 构造 | 作用 |
| --- | --- |
| `:` | 命中 safe builtin，绕过命令头检查 |
| 外层双引号 | 让整个表达式成为一个参数；双引号不阻止 `$[...]` 展开 |
| `$[...]` | 旧式 Bash 算术展开，静态规则漏掉了它 |
| `x[...]` | 数组下标求值；让算术解释器处理展开文本 |
| `$'...'` | ANSI-C quoting，在授权后重建危险字符 |
| `\x24\x28` | 解码为 `$(` |
| `touch /tmp/x` | 证明命令替换产生的副作用 |
| `; printf 0` | 提供合法算术结果，避免下标为空 |
| `\x29` | 解码为 `)` |

原始 PoC 选择显式数组下标和十六进制转义，是为了让求值路径清楚、稳定、容易验证。它不是字符数最短的写法；实际报告不应为了 golf 牺牲可复现性和可读性。

## 7. 影响

- 绕过 allowlist 和人工审批，执行任意主机命令。
- 权限范围是 Gateway 或 node 进程的权限，不自动等于 root。
- 在 node-host 场景中，等价于对配对节点的远程代码执行。
- 可读取环境变量、仓库凭据、部署密钥，并进一步横向移动。
- `ask: off` 时不产生审批事件，命令头看起来只是 `:`，检测难度较高。

这不是内核漏洞，也不是内存破坏。它是授权层和真实 shell 之间的 parser differential。Gateway/node 默认的 `full/off` 本身就没有这项策略限制；风险集中在明确使用 allowlist 作为安全边界的部署。

## 8. 修复

修复提交 `3f34977` 在 `exec-authorization-risks.ts:65` 的正则中加入 `\$\[`，使 `$[...]` 也进入动态参数阻断路径。新增测试在真实 Bash 下执行命令，并确认审批前没有 spawn、marker 文件不存在。

修复预计随 `2026.10.10` 发布；写作时公告仍是 draft，CVE 尚未分配。

## 9. 防御建议

代码层：

- 不要只依赖“命令头是否 safe builtin”，要对每个 builtin 做参数级策略。
- `:`、`true`、`false` 最好只允许零参数或纯字面量参数。
- `cd` 只允许明确的字面路径，拒绝动态展开。
- 对 `$[...]`、`$((...))`、`$()`、反引号、`${...}`、process substitution 和 ANSI-C 转义重建统一阻断或强制审批。
- 尽量用 argv/`execve` 直接执行；必须使用 shell 时，使用封闭语法而不是黑名单。
- 不要把 `bash`、`sh`、`python`、`node` 放进 `safeBins`。

部署层：

- 以低权限用户运行 Gateway/node。
- 使用容器、seccomp、AppArmor 或 Landlock 限制 blast radius。
- 不把长期凭据放在 exec 环境中。
- 对高风险命令启用 `ask: always`，但不要把它当作唯一防线。
- 监控 safe builtin 携带 expansion、异常 shell 子进程和审批绕过行为。

## 10. 时间线

| 时间（UTC） | 事件 |
| --- | --- |
| 2026-10-28 12:56 | 创建私有 draft advisory |
| 2026-10-30 11:41 | 修复提交 `3f34977` 合并 |
| 2026-10-30 11:43 | 维护者确认漏洞并给出修复 |

## 11. 披露状态

本文是私有协调披露材料。不要在维护者确认前公开 payload、截图或完整技术细节。任何后续公开版本都应更新受影响/修复版本、CVE 状态和验证结果。