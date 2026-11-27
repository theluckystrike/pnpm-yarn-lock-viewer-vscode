# pnpm & Yarn Lockfile Auditor for VS Code

Inspect `pnpm-lock.yaml`, `yarn.lock` and `bun.lock` files in VS Code without running pnpm, Yarn, Bun, or making any network requests. Large lockfiles often hide duplicate copies of the same package at different versions, missing SHA-512 integrity hashes, non-HTTPS or unexpected third-party registry URLs, git tarball pins, or tangled workspace links. This extension parses pnpm, Yarn and Bun lockfiles statically in plain JavaScript with zero cloud calls.

![pnpm & Yarn Lockfile Auditor showing duplicate package versions, dependency depth summary, integrity hash and registry audit, and workspace link map](images/screenshot.png)

## What it opens

- `pnpm-lock.yaml` (and `*.pnpm-lock.yaml`) pnpm v6 and v9 lockfiles.
- `yarn.lock` Yarn v1 classic and Yarn Berry YAML lockfiles.
- `bun.lock` Bun JSONC text lockfiles.
- Any matching file via the Command Palette or Explorer context menu (Open in pnpm & Yarn Lockfile Auditor).
- Nothing to install, no package manager invoked, no cloud or network calls.

## The free part

- Lockfile summary bar: shows format (`pnpm`, `Yarn`, or `Bun`), lockfile version, line count, resolved package count, duplicate package count, workspace importer count, max dependency depth, and static findings.
- Duplicate package version detector: groups resolved packages by name and lists every package resolved to two or more versions.
- Integrity hash and registry audit: flags missing integrity hashes, weak SHA-1 checksums, non-HTTPS registry URLs, git or file protocol resolutions, and non-default registries.
- Dedicated tabs for All Packages, Duplicates, Workspaces, Registries & Integrity, and Static Findings.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown duplicate version, registry, integrity hash and workspace audit for one lockfile or a folder, compare two `pnpm-lock.yaml`, `yarn.lock` or `bun.lock` files in Markdown, or export Markdown and CSV resolved package inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 10,000-line `pnpm-lock.yaml` or `yarn.lock` in plain text makes it easy to miss three copies of `lodash` or `zod`, a package pulled over plain HTTP, or a missing `sha512` integrity digest. A local auditor puts duplicates, workspace links, registries, hashes and findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-pnpm-yarn-lock-viewer/](https://vscode.zovo.one/extensions/zovo-pnpm-yarn-lock-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
