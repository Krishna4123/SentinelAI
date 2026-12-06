# SentinelAI agent workspace setup

Prepared for the current Windows workspace and OpenCode 1.x setup. This package contains instructions and agent definitions, not application implementation.

## Files and placement

Extract the download to a temporary folder. Copy its contents into `D:\Projects\AI-Projects\SentinelAI` so that AGENTS.md is directly in that directory.

| Relative path | Purpose |
| --- | --- |
| `AGENTS.md` | Shared project, learning, and safety instructions |
| `.opencode/agents/sentinel-planner.md` | Planning and project inspection |
| `.opencode/agents/sentinel-mentor.md` | Rust teaching and code review |
| `.opencode/agents/sentinel-reviewer.md` | Security review and test design |
| `.gitignore` | Exclude generated output, environments, and common local secrets |
| `docs/setup-workspace.md` | This setup guide |

If one of these files already exists, compare and merge it instead of overwriting it. Keep the existing project opencode.json and user-level configuration. This package does not replace either configuration file.

## What the roles can do

Each role is a primary OpenCode agent. Its YAML header requires approval for file reading, listing, and searching. Other tools default to deny; editing, shell execution, delegation, and external-directory access are explicitly denied. Use one-time approval for permitted inspections.

The role definitions make the initial sessions suitable for advice and review while the user is the writer. This is not an OS sandbox. OpenCode may still perform its own startup/background work; these permissions govern agent tool calls. Antigravity's built-in agent has separate settings.

All three files select `opencode/deepseek-v4.1-flash-free`, the coding model selected during setup. Its free availability may change. If it is unavailable, choose another reviewed model before sending project context; do not silently switch to a paid model.

The text after the YAML header is the role prompt. AGENTS.md supplies shared instructions. Keep these files understandable and review changes to them as part of the project.

## Check that the agent definitions load

Use a new ordinary PowerShell terminal:

```powershell
Set-Location -LiteralPath "D:\Projects\AI-Projects\SentinelAI"
opencode agent list
```

The list should include sentinel-planner, sentinel-mentor, and sentinel-reviewer. Loading the files is not a substitute for observing approval behavior. The first inspection request should ask before reading a file. If it runs without asking, inspect the loaded agent permissions before continuing.

## Establish the repository baseline

First check the repository root from SentinelAI:

```powershell
git rev-parse --show-toplevel
```

- If it prints the SentinelAI directory, use the existing repository.
- If it says the directory is not a Git repository, initialize it with `git init -b main`.
- If it prints a parent or different directory, inspect that existing repository relationship before initializing or staging anything.

Then inspect the working tree:

```powershell
git status --short
```

Make an initial commit only after reviewing the files and any existing staged work. Stage explicit reviewed paths; do not blindly stage the whole directory. Never invent Git identity details or push a repository as part of this setup. The next mentoring step can handle the first commit with the user's actual output.

## Open the terminal workspace

Create three OpenCode terminals and one ordinary PowerShell terminal in Antigravity. Use its Split Terminal UI or command palette if available. Menu wording may differ by Antigravity version. For a narrow screen, two visible panes with additional tabs can be easier to read.

In each terminal first run:

```powershell
Set-Location -LiteralPath "D:\Projects\AI-Projects\SentinelAI"
```

Then launch one role per terminal:

```powershell
opencode --agent sentinel-planner
```

```powershell
opencode --agent sentinel-mentor
```

```powershell
opencode --agent sentinel-reviewer
```

Keep the fourth terminal at PowerShell for user-run commands. Launch new sessions normally; do not add --auto. These are independent conversations sharing files, not automatically coordinated agents. The user passes findings and assignments between them.

Start by sending work only to the planner. Other sessions can remain idle. Before parallel implementation, establish a Git baseline and use explicit file ownership or worktrees.

## First planner prompt

```text
Follow AGENTS.md. First use your file-reading tool to read .gitignore, then inspect the existing SentinelAI project using only approved file-inspection tools.

Summarize what is actually present. Identify any application code already implemented and separate it from setup files.

Our next setup milestone is to verify Python and uv, then prepare the project environment while retaining a real Rust core. Do not assume those tools are installed.

Give me at most three next steps, explain why each is needed, and list any output you need from my manual PowerShell terminal. Preserve our existing project direction.

Do not edit files, execute commands, access the sibling rust-playground, or generate the application.
```

Review the planner's findings before assigning implementation work. The initial read/search should require a one-time approval. If the tool is blocked, do not weaken its permissions as a workaround; report what the role needs and why.

## Handoff template

Copy this short structure between agent sessions when needed:

```text
Goal:
Observed files/state:
Decision already made:
Question for this role:
Evidence or relevant output:
```

## Checks performed on this package

- Parsed each YAML header and checked its mode, selected model, and permission rules.
- Checked that role names match filenames and the documented directory layout.
- Checked the archive contents and relative paths.
- OpenCode startup on the user's Windows installation still needs the agent-list check above; this package was not executed on that computer.

## Official references

- [OpenCode V1 agents](https://opencode.ai/v1/docs/agents/): Markdown agent files, primary mode, and per-agent permissions.
- [OpenCode V1 CLI](https://opencode.ai/v1/docs/cli/): agent list, --agent, and model flags.
- [OpenCode V1 permissions](https://opencode.ai/v1/docs/permissions/): approval actions and agent precedence.
- [OpenCode project instructions](https://opencode.ai/docs/instructions/): AGENTS.md guidance. Some documentation routes now describe V2; the agent definitions in this package use the versioned V1 format.
- [VS Code terminal basics](https://code.visualstudio.com/docs/terminal/basics): reference for the related terminal UI; Antigravity may differ.

Reference check date: 2026-12-05.
