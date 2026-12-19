# Architecture

1. The CLI validates the Git checkout and runs pinned Gitleaks in a bounded worker. The scanner returns JSON through a pipe. The parser validates size, shape, and finding metadata.
2. The detection registry maps scanner rules and vetted credential patterns to likely providers and types.
3. An explicit provider config can enable narrowly scoped inventory reads. A local key ID or trusted issuance record must link the finding to an exact provider record. The adapter uses an independent account identity and returns status, observation time, and match quality.
4. The severity policy combines detection confidence, fixture indicators, repository exposure, deployment context, and provider evidence. Masked data feeds both report formats.
5. History rewriting uses a separate local workflow with preview, a verified mirror, and terminal confirmation. The recovery command checks the mirror before restoring a separate worktree.

## Source layout

| Path | Responsibility |
|---|---|
| `src/gawblin/` | CLI, scanner boundary, detection, provider status, reports, and history operations |
| `src/gawblin/status_adapters/` | Provider inventory connectors |
| `tests/` | Unit and end-to-end coverage with synthetic findings |
| `benchmark/` | Sequential synthetic benchmark |
| `scripts/` | Guided installation and Windows wheel packaging |
| `docs/rotation/` | Provider credential rotation references |

See the [README](../README.md) for setup, supported providers, and report examples.
