# OpenSpec Changes Workflow

> **Constitution:** [openspec/project.md](../project.md) | **Config:** [openspec/config.yaml](../config.yaml) | **Capabilities:** [openspec/specs/INDEX.md](../specs/INDEX.md) | **Master Plan:** [PLAN.md](../../PLAN.md)

Following `Fission-AI/OpenSpec` conventions, every non-trivial feature, protocol integration, or architectural modification after Phase 1 spec lock is proposed and executed as an isolated change folder under `openspec/changes/<kebab-case-change-id>/`:

```text
openspec/changes/<change-id>/
├── proposal.md   # Why the change is needed, scope, affected capabilities & guards
├── design.md     # Technical design (enum dispatch, zero-panic invariants, schemas)
├── tasks.md      # Ordered implementation checklist with concrete verification commands
└── specs/
    └── <capability>/
        └── spec.md   # ADDED / MODIFIED / REMOVED RFC 2119 requirements & scenarios
```

## Lifecycle
1. **Propose:** Author `proposal.md`, `design.md`, `tasks.md`, and delta `specs/` referencing the relevant capability in [openspec/specs/INDEX.md](../specs/INDEX.md).
2. **Validate:** Verify zero contradiction with [openspec/config.yaml](../config.yaml) engineering guards (zero `dyn`, zero panics, RPC-only, no `vm.prank`).
3. **Implement & Prove:** Execute `tasks.md` with automated tests (`cargo nextest`, Foundry real-EOA fork proofs, Creusot/UX checks as applicable).
4. **Archive & Index:** Merge accepted deltas into `openspec/specs/<capability>/spec.md`, archive the completed change under `openspec/changes/archive/`, and update [PLAN.md](../../PLAN.md) & [STATE.md](../../STATE.md).
