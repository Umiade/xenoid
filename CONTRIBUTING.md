# Contributing to Xenoid

Keep each change to one contract. State what broke or what behavior changes, which layer owns it, and what evidence verifies the change. Use the existing build and verification paths.

## Licensing and source headers

[NOTICE](NOTICE) lists the controlling licenses. More-specific and third-party notices take precedence over the Xenoid default. Preserve copyright, attribution, and license notices when modifying or redistributing covered material.

| Path or material | License or controlling notice |
| --- | --- |
| Xenoid original source without a more-specific notice | `GPL-3.0-or-later` ([LICENSE](LICENSE)) |
| `native/xenoid-kmod/xenoid_kmod.c`, `native/xenoid-ebpf/xenoid_pathhide.bpf.c` | `GPL-2.0-only` |
| AOSP interface definitions and other files retaining Apache License 2.0 headers | `Apache-2.0` |
| GPL-covered material in `native/xenoid-keymint/`, including `native/xenoid-keymint/rust/teesim-km/` | `GPL-3.0-or-later`; derived from TEESimulator. The Rust crate declares this identifier. |
| `data/cellular/` | [Dataset notices](data/cellular/LICENSES.txt) |
| Optional mihomo proxy engine | `GPL-3.0-only`; Xenoid does not relicense it |
| Other externally obtained assets | Their respective upstream terms; not relicensed by Xenoid |

Put `SPDX-License-Identifier:` followed by the applicable identifier on line 1 of every new source file, using the file's comment syntax. If line 1 is a `#!` line, put the identifier on line 2. Retain existing upstream notices. Path-specific license texts are in [LICENSES/](LICENSES/).

## Commit messages and sign-off

Activate the repository hooks and sign off on every commit with `git commit -s`:

```sh
git config core.hooksPath .githooks
git commit -s -m 'fix(runtime): reject stale image records'
```

The [commit-message hook](.githooks/commit-msg) checks the first line. Use lowercase English ASCII in Angular form: `type(scope): subject`. The hook allows omitting the scope and adding `!` before the colon for a breaking change. Start the scope and subject with a lowercase letter or digit. Keep the header to at most 100 characters and do not end it with a period. Allowed types are `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`, `revert`, `style`, and `test`. Do not bypass the hook.

The `Signed-off-by:` line certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/). It is part of the public commit record, not a cryptographic signature. Do not sign off on work you cannot certify under the DCO.

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

## Privacy and clean-room contributions

Base changes on public, appropriately licensed sources, documented interfaces, and reproducible tests with synthetic inputs. Cite the source and retain its notices when importing permitted material. Never commit or bundle proprietary Google or OEM binaries, imported APKs, credentials, keyboxes, proxy configurations, captures, private runtime state, or workstation paths. Keep those inputs local and untracked; do not include them in issue reports or pull requests.

Use English throughout the tracked tree except in `README_CN.md` and `CHANGELOG_CN.md`. Run `python3 scripts/audit-sensitive-data.py` before every commit and resolve all findings. The audit checks both prospective worktree files and staged content.

## Verification

Host Python must run on Python 3.9 or newer with the standard library only. Host shell scripts must remain compatible with macOS `/bin/bash` 3.2; do not use Bash 4 additions such as associative arrays, `mapfile`, or `${var,,}`.

1. Run the narrowest check that exercises the changed behavior. See [Build Xenoid Components](docs/build.md) for the component contracts.
2. Run `./scripts/verify.sh --fresh` for fresh static evidence.
3. For runtime or protection changes, run `./xenoid doctor --require-runtime` against a running, owned instance on a supported host. `doctor` is read-only; it does not start or repair the runtime. Include focused live checks for the affected Android surfaces.

Report the commands you ran, their results, and any checks you did not run. Keep evidence redacted.
