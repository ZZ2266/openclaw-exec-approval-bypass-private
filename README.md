# OpenClaw exec approval bypass — private research blog

> **CONFIDENTIAL / PRIVATE COORDINATED DISCLOSURE MATERIAL**
>
> This repository contains unpublished security research about OpenClaw. Keep it private. Do not enable GitHub Pages, public forks, releases, discussions, issues, or a public wiki.

## Articles

- [中文：OpenClaw exec 审批绕过](zh-CN.md)
- [English: OpenClaw exec approval bypass](en.md)

## Status

| Item | Value |
| --- | --- |
| Advisory | `GHSA-rp58-6f5f-3f95` (draft) |
| Finding | Exec approval bypass via ANSI-C reconstruction in legacy arithmetic expansion |
| Class | CWE-78 / command injection / policy bypass |
| Severity | High |
| Reporter | Zhou Qiuyue (`@ZZ2266`) |
| Fix commit | `3f34977399eb5538a0d4286a6d488283d7abf6b5` |
| CVE | Not assigned at the time of writing |
| Public disclosure | Not yet coordinated |

## Scope of this repository

The blog explains the security model, root cause, harmless reproduction, impact, fix, and defensive lessons. It is not a general-purpose exploit kit. The reproducer uses a marker only.

See [SECURITY.md](SECURITY.md) before sharing or changing repository visibility.