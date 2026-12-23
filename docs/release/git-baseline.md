# Git baseline and safe initialization plan

Date: 2026-12-22
Status: repository is **not** under version control. No git write command was run
by this investigation.

## Findings

Commands were run from `G:\AI\VecSpear` (read-only inspection only):

```text
$ git rev-parse --is-inside-work-tree
fatal: not a git repository (or any of the parent directories): .git

$ git status
fatal: not a git repository (or any of the parent directories): .git

$ git --version
git version 2.55.0.windows.1

$ git config --get init.defaultBranch
master

$ git config --get core.autocrlf
true

$ git config --get core.eol
# no output: unset
```

- No `.git` directory exists in `G:\AI\VecSpear` (`Test-Path .git` is false).
- A `.gitignore` already exists with four entries:
  `/target`, `**/*.rs.bk`, `*.pdb`, `.DS_Store`.
- Git identity is configured globally (`user.name=MHAT-DEV`,
  `user.email=29307350+MHAT-DEV@users.noreply.github.com`).
- Effective Git settings on this host: `init.defaultBranch=master`,
  `core.autocrlf=true`, `core.eol` unset. `git init -b main` still names the
  branch explicitly. With `core.autocrlf=true`, text files are normalized to LF
  in history and checked out with CRLF on Windows.
- The workspace has no remote configured because it has no repository at all.

## .gitignore review

The current file is adequate for the build output: `/target` covers all Rust
artifacts, `*.pdb` covers Windows debug symbols and `.DS_Store` covers macOS
Finder files. `Cargo.lock` is intentionally **not** ignored and should be
committed: the workspace contains binaries/examples and reproducible builds are
a release goal.

Optional additions only if those tools are used: `.vs/`, `.idea/`, `.vscode/`,
`*.log`, `.env*`. None is required today.

There is no `.gitattributes`. With `core.autocrlf=true` the checkout bytes differ
between Windows (CRLF) and Linux/macOS (LF). That does not break the Rust build,
but it makes diffs and any byte-level checks platform-dependent. Decide before
the first commit; a common policy is:

```gitattributes
* text=auto eol=lf
```

`.gitattributes` is a root file and is not owned by this review, so it was not
created.

## Safe initialization plan (for a human)

This was not executed. Run from `G:\AI\VecSpear`:

```powershell
# 0. Decide line endings first (optional but recommended). On this host
#    core.autocrlf=true, so text files are committed as LF and checked out as
#    CRLF on Windows. Add .gitattributes (for example "* text=auto eol=lf")
#    before the first commit if all platforms should see identical bytes.

# 1. Initialize with an explicit branch name (overrides init.defaultBranch=master).
git init -b main

# 2. Inspect what would be tracked before staging anything.
git status --short
git add -n .

# 3. Confirm target/ and *.pdb are absent from that list, then review the
#    staged file list once more.
git add .
git status --short

# 4. Create the initial commit.
git commit -m "Initial commit: VecSpear Phase 1 prototype"

# 5. Later, after the owner decides on a remote and license:
#    git remote add origin <repository-url>
#    git push -u origin main
```

Notes:

- Do not commit `target/`; the existing `.gitignore` already prevents it.
- The repository URL in `Cargo.toml` (`https://example.invalid/vecspear`) is a
  placeholder. Set the real remote only when one exists.
- No tag yet. `v0.1.0` would be premature until the license decision and the
  Phase 1 acceptance items are resolved.
- Line endings: `core.autocrlf=true` is set on this host, so text files are
  stored as LF and checked out as CRLF on Windows. If a mixed-OS team wants one
  explicit policy, add `.gitattributes` first, not after history exists.
