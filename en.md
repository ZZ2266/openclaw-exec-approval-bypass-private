# OpenClaw exec approval bypass: safe builtins, legacy arithmetic, and a shell semantic gap

> **PRIVATE COORDINATED-DISCLOSURE DRAFT. DO NOT SHARE PUBLICLY.**
>
> Author: Zhou Qiuyue (`@ZZ2266`)  
> Advisory: `GHSA-rp58-6f5f-3f95` (draft)  
> Class: CWE-78, command injection / exec policy bypass  
> Severity: High  
> Fix commit: `3f34977399eb5538a0d4286a6d488283d7abf6b5`  
> CVE: Not assigned at the time of writing

## Summary

In allowlist mode, OpenClaw treats the POSIX `:` builtin as a safe command that needs no approval. However, the argument to `:` is still expanded by the shell before the builtin runs. An attacker can make the authorization layer see only `:` plus a seemingly ordinary dynamic argument, while Bash later decodes ANSI-C escapes into `$(...)` and evaluates them through legacy arithmetic expansion `$[...]`.

The result is command execution without an allowlist entry or an approval prompt. The bug is a semantic gap between OpenClaw's exec authorization layer and the real shell, not a memory-corruption issue.

## 1. From the agent to the shell

OpenClaw's exec tool accepts a command string, not a pre-parsed argv. The normal path is:

```text
model/agent emits a tool call
  -> exec tool receives the command string
  -> command parser identifies dynamic arguments and shell wrappers
  -> allowlist or safe-builtin matching
  -> security + ask decide allow, deny, or approval
  -> final command is rendered
  -> spawn `bash -lc <command>`
  -> Bash performs expansion and executes
```

Relevant code paths:

- `src/agents/bash-tools.exec-run.ts:203`: exec tool entry point.
- `src/agents/bash-tools.exec-run.ts:298-319`: policy resolution for `security` and `ask`.
- `src/agents/bash-tools.exec-run.ts:558`: entry into `runExecProcess()`.
- `src/agents/bash-tools.exec-host-spawn.ts:18-48`: shell argv construction and process launch.

The important point is that authorization and execution use the same string, but not the same semantic model. The authorization layer is an approximate static analyzer; Bash is the final grammar and expansion engine.

## 2. Allowlist, approval, and safe builtins

`security: "allowlist"` allows only an allowlisted executable or an internal safe builtin. `ask: "off"` means that a match runs without an interactive approval prompt.

OpenClaw maintains a closed safe-builtin set in `src/infra/exec-safe-builtins.ts:7-14`:

```ts
const DEFAULT_SAFE_BUILTINS = new Set([
  ":", "cd", "false", "pwd", "test", "true",
]);
```

The classifier at `:35-51` takes `argv[0]` as the command head. If it is in the set and is not a predicate builtin such as `test`/`[`, the segment is accepted. Therefore:

```bash
: "arbitrary argument"
```

is labeled `safeBuiltins` and needs no explicit allowlist entry.

That is reasonable for `:` itself: POSIX `:` is a null utility. It invokes no external program, does not modify the environment, and returns success. It cannot, however, prevent the shell from expanding its arguments before the builtin is called.

## 3. The shell semantics that matter

A shell expands a simple command before executing it. For:

```bash
: "$(touch /tmp/x)"
```

the order is not "run `:` and then inspect the argument". It is:

```text
1. Expand the argument; run $(touch /tmp/x).
2. Produce the resulting argument.
3. Finally invoke :, the null builtin.
```

A safe builtin is therefore not a safe container for arbitrary arguments. `:`, `true`, and `false` become expansion carriers if their operands are unrestricted.

Bash also provides two mechanisms that are easy for static analysis to miss:

- `$'...'`: ANSI-C quoting, including numeric escapes such as `\x24` and `\44`.
- `$[...]`: legacy arithmetic expansion; array-subscript expressions are evaluated.

Examples:

```bash
$'\x24\x28'   # decodes to $(
$[1 + 2]      # arithmetic expansion, result 3
```

## 4. Root cause: three assumptions

### 4.1 Safe-builtin classification only checks the command head

`isSafeBuiltinSegment()` starts with `argv[0]`. When the head is `:`, a non-predicate builtin is accepted without an operand-level policy.

### 4.2 Dynamic-argument detection misses `$[`

The command analyzer identifies `$[...]` as an `arithmetic_expansion` and emits a `dynamic-argument` risk. But the matcher in `src/infra/exec-authorization-risks.ts:62-66` covers `$VAR`, `${...}`, `$(...)`, backticks, `<(...)`, and so on, while missing `$[`:

```ts
risk.kind === "dynamic-argument" &&
/(?:\$[A-Za-z0-9_@*?#$!-]|\$\{|`|\$\(|[<>]\()/u.test(risk.text)
```

As a result, `hasBlockingRisk()` returns `null` and the command never enters the blocking path.

### 4.3 Safe builtins keep their original shell text

`src/infra/exec-authorization-render.ts:138-147` and `:269-271` preserve the original command for `safeBuiltins`, because those commands need shell semantics. The dangerous structure is therefore passed to Bash intact.

## 5. Trigger path

Preconditions:

1. A non-Windows host with a Bash-compatible shell.
2. `security: "allowlist"` and `ask: "off"`, or another path that does not trigger human approval.
3. The attacker can influence the agent's command, typically through prompt injection or untrusted content in model context.
4. The command reaches Gateway exec or node-host `system.run` authorization.

Test configuration:

```ts
defaults: {
  security: "allowlist",
  ask: "off",
  askFallback: "deny",
}
```

Harmless reproducer:

```bash
: "$[ x[$'\x24\x28printf OC_ARITH_RCE >&2;printf 0\x29'] ]"
```

Execution:

```text
1. Authorization sees head = ":" and labels it a safe builtin.
2. Dynamic-argument analysis sees $[...] but the regex misses $[.
3. ask: off means no approval request is created.
4. Rendering preserves the original command.
5. Bash decodes $'...':
   \x24\x28 -> $(
   \x29     -> )
6. Arithmetic expansion evaluates the array subscript and runs the reconstructed command substitution.
7. printf 0 provides a valid index value of 0.
8. : receives 0 and does nothing; OC_ARITH_RCE has already been written to stderr.
```

A harmless Git Bash trace looks like:

```text
++ printf OC_ARITH_RCE
++ printf 0
++ : 0
```

This demonstrates that the side effect happens before `:` is invoked.

## 6. Payload construction

| Element | Purpose |
| --- | --- |
| `:` | Matches a safe builtin and passes the command-head check |
| Outer double quotes | Keep the expression as one argument; double quotes do not suppress `$[...]` |
| `$[...]` | Legacy Bash arithmetic expansion, missing from the static rule |
| `x[...]` | Array-subscript evaluation; makes the arithmetic interpreter process the expanded text |
| `$'...'` | ANSI-C quoting; reconstructs dangerous characters after authorization |
| `\x24\x28` | Decodes to `$(` |
| `touch /tmp/x` | Demonstrates a command-substitution side effect |
| `; printf 0` | Supplies a valid arithmetic result instead of an empty subscript |
| `\x29` | Decodes to `)` |

The original PoC uses an explicit array subscript and hex escapes to make the evaluation path clear, stable, and easy to verify. It is not character-golf; a report should not trade reproducibility or clarity for a shorter string.

## 7. Impact

- Bypasses allowlist and human approval to execute arbitrary host commands.
- Runs with the Gateway or node process privileges; it is not automatically root.
- On a node host, this means remote code execution on the paired node.
- Can expose environment variables, repository credentials, and deployment secrets, enabling lateral movement.
- With `ask: off`, no approval event is generated and the command head looks like a harmless `:`.

This is not a kernel bug or a memory-corruption issue. It is a parser differential between the authorization layer and the real shell. The default Gateway/node policy is already `full/off`; the risk is concentrated in deployments that intentionally rely on allowlist as a security boundary.

## 8. Fix

Commit `3f34977` adds `\$\[` to the regex in `exec-authorization-risks.ts:65`, routing `$[...]` through the dynamic-argument blocking path. The new test executes commands under real Bash and verifies that no process is spawned before approval and that the marker is absent.

The fix is expected in `2026.10.10`. At the time of writing, the advisory is still a draft and no CVE has been assigned.

## 9. Defenses

Code:

- Do not base safety solely on the command head; apply an operand policy per builtin.
- Prefer zero-argument or literal-only operands for `:`, `true`, and `false`.
- For `cd`, require a literal path and reject dynamic expansion.
- Block or require approval for `$[...]`, `$((...))`, `$()`, backticks, `${...}`, process substitution, and ANSI-C reconstruction.
- Prefer direct argv/`execve`; if a shell is required, use a closed grammar rather than a denylist.
- Do not put `bash`, `sh`, `python`, or `node` in `safeBins`.

Deployment:

- Run Gateway/node as an unprivileged user.
- Use containers, seccomp, AppArmor, or Landlock to limit blast radius.
- Keep long-lived credentials out of the exec environment.
- Use `ask: always` for high-risk commands, but do not treat it as the only defense.
- Monitor safe builtins carrying expansions, unexpected shell children, and approval-bypass behavior.

## 10. Timeline

| Time (UTC) | Event |
| --- | --- |
| 2026-10-28 12:56 | Private draft advisory created |
| 2026-10-30 11:41 | Fix `3f34977` merged |
| 2026-10-30 11:43 | Maintainer confirms the issue and provides the fix |

## 11. Disclosure status

This article is private coordinated-disclosure material. Do not publish the payload, screenshots, or full technical detail before maintainer coordination. Any later public version should update affected/fixed versions, CVE status, and verification results.