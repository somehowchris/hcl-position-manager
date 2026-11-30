# Affect UI adoption

IMG_1563 organizes its page around a dominant image field, a transition into warm paper and a focal object with secondary connections. The current workbench has a pale navigation shell, an inset terrain banner and framed charts. The mismatch is strongest in the first fold and the Rail Map. The existing browser tests check the workflow, accessibility and reflow. They capture the screens without comparing their composition to a reference.

Affect UI supplies interaction primitives. The Glacier workbench owns the composition, warm palette, artwork and semantics. Judge the first fold at phone and desktop widths by its clear focal point, the transition from artwork to working surface and the visibility of the next action. The Rail Map should emphasize the selected operation and its actual dependencies without changing chain, wave or ordering facts. A still image establishes visual organization. Interactive behavior needs its own browser assertions.

## Source and coverage

The public catalog lists 270 items across five categories. The figures count catalog entries once, even where Classic and Clean variants exist. The detailed inventory gives each item an access tier and a workbench fit. Candidate entries require a product use and component-level validation before integration. The public source is pinned to commit `3b828ea7e378964e2275e5fe68213fa44796a959`. [Catalog](https://www.affectui.com/llms-full.txt) · [MIT source](https://github.com/flohoeller/affectui/tree/3b828ea7e378964e2275e5fe68213fa44796a959) · [License](https://www.affectui.com/license) · [Terms](https://www.affectui.com/terms)

| Category | MIT | Pro | Total |
|---|---:|---:|---:|
| Components | 51 | 111 | 162 |
| Screens | 0 | 53 | 53 |
| Blocks | 2 | 14 | 16 |
| Illustrations | 18 | 13 | 31 |
| Motion | 4 | 4 | 8 |
| **Total** | **75** | **195** | **270** |

## Integrated components

- Segmented Control powers Review’s Valuation and Flow tabs. It uses the existing localized labels, tab state and evidence. The local source patch handles strict indexed access, reduced-motion scrolling, tokenized hover text and a forced-colors selection indicator.
- Separator implements the existing divider in the shell controls, Review and Rail Map. The upstream source and MIT notice are in the vendored directory.
- Both read the existing workbench’s light, dark and forced-colors tokens. Review’s approved amount, expiry and export predicate use the existing decision and payload path. [Production journeys](../apps/web/e2e/workbench-journey.spec.ts)

## Pro access

Affect UI requires a licensed seat and registry access for Pro source. Its terms allow integrated use in an open-source product when each Pro file retains the vendor notice. Its terms restrict standalone redistribution as a component library. The candidate mappings below are based on the public documentation. The app includes two MIT components. [Pro installation](https://www.affectui.com/docs/installation) · [License](https://www.affectui.com/license)

## Validation

The production build, typecheck, lint, palette guard, 12 Storybook browser tests, 23 critical user journeys and 52 existing accessibility and functional gates passed. The Review journey uses the actual Valuation and Flow tabs to check arrow keys, Home, tab selection, focus, horizontal graph reflow and forced-colors selection. Export gate tests still exercise approval expiry, fixture-backed payload verification and the certified Solo value under Joint comparison. The live backend returns a non-exportable offline preview.

## Components

| Item | Access | Workbench fit |
|---|---|---|
| [Agent Checkpoints](https://www.affectui.com/components/agent-checkpoints) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent Crew](https://www.affectui.com/components/agent-crew) | Pro | No current product use |
| [Agent Cursors](https://www.affectui.com/components/agent-cursors) | Pro | No current product use |
| [Agent Finder](https://www.affectui.com/components/agent-finder) | Pro | No current product use |
| [Agent Findings](https://www.affectui.com/components/agent-findings) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent Flame Graph](https://www.affectui.com/components/agent-flame-graph) | Pro | No current product use |
| [Agent Fleet](https://www.affectui.com/components/agent-fleet) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent Graph](https://www.affectui.com/components/agent-graph) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent Handoff](https://www.affectui.com/components/agent-handoff) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent Inbox](https://www.affectui.com/components/agent-inbox) | Pro | No current product use |
| [Agent Issue Stack](https://www.affectui.com/components/agent-issue-stack) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent Lanes](https://www.affectui.com/components/agent-lanes) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent Ledger](https://www.affectui.com/components/agent-ledger) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent Loop](https://www.affectui.com/components/agent-loop) | Pro | No current product use |
| [Agent Metro Map](https://www.affectui.com/components/agent-metro-map) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent Monitor](https://www.affectui.com/components/agent-monitor) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent Org Chart](https://www.affectui.com/components/agent-org-chart) | Pro | Strata · ownership tree and attribution |
| [Agent Overlap Map](https://www.affectui.com/components/agent-overlap-map) | Pro | No current product use |
| [Agent Plan](https://www.affectui.com/components/agent-plan) | Pro | Score · source, phases and diagnostics |
| [Agent Queue](https://www.affectui.com/components/agent-queue) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent Recap](https://www.affectui.com/components/agent-recap) | Pro | No current product use |
| [Agent Router](https://www.affectui.com/components/agent-router) | Pro | No current product use |
| [Agent Sequence](https://www.affectui.com/components/agent-sequence) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent State Machine](https://www.affectui.com/components/agent-state-machine) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent Steering](https://www.affectui.com/components/agent-steering) | Pro | No current product use |
| [Agent Time Split](https://www.affectui.com/components/agent-time-split) | Pro | No current product use |
| [Agent Timing](https://www.affectui.com/components/agent-timing) | Pro | No current product use |
| [Agent Trail](https://www.affectui.com/components/agent-trail) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent Tree](https://www.affectui.com/components/agent-tree) | Pro | Rails · choose a focal step and trace real dependencies |
| [Agent Workbench](https://www.affectui.com/components/agent-workbench) | Pro | No current product use |
| [AI Answer](https://www.affectui.com/components/ai-answer) | Pro | No current product use |
| [Approval Card](https://www.affectui.com/components/approval-card) | Pro | Review · proofs, guards and recovery |
| [Approval Gates](https://www.affectui.com/components/approval-gates) | Pro | Review · proofs, guards and recovery |
| [Autonomy Dial](https://www.affectui.com/components/autonomy-dial) | Pro | No current product use |
| [Avatar](https://www.affectui.com/components/avatar) | MIT | No current product use |
| [Away Summary](https://www.affectui.com/components/away-summary) | Pro | No current product use |
| [Badge](https://www.affectui.com/components/badge) | MIT | Fleet · exceptions, filters and portfolio drill-down |
| [Billing Schedule](https://www.affectui.com/components/billing-schedule) | Pro | No current product use |
| [Breadcrumb](https://www.affectui.com/components/breadcrumb) | MIT | Shell · orientation and route controls |
| [Breakdown Chart](https://www.affectui.com/components/breakdown-chart) | Pro | Strata · ownership tree and attribution |
| [Button](https://www.affectui.com/components/button) | MIT | Shell · orientation and route controls |
| [Card](https://www.affectui.com/components/card) | MIT | Review · proofs, guards and recovery |
| [Change Summary](https://www.affectui.com/components/change-summary) | MIT | Review · proofs, guards and recovery |
| [Chat Composer](https://www.affectui.com/components/chat-composer) | Pro | No current product use |
| [Checkbox](https://www.affectui.com/components/checkbox) | MIT | Fleet · exceptions, filters and portfolio drill-down |
| [Cited Answer](https://www.affectui.com/components/cited-answer) | Pro | No current product use |
| [Code Block](https://www.affectui.com/components/code-block) | MIT | Review · proofs, guards and recovery |
| [Collaboration Stream](https://www.affectui.com/components/collaboration-stream) | Pro | No current product use |
| [Color Picker](https://www.affectui.com/components/color-picker) | MIT | No current product use |
| [Combobox](https://www.affectui.com/components/combobox) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Command Menu](https://www.affectui.com/components/command-menu) | Pro | Shell · orientation and route controls |
| [Comment Thread](https://www.affectui.com/components/comment-thread) | MIT | No current product use |
| [Comments Panel](https://www.affectui.com/components/comments-panel) | Pro | No current product use |
| [Commit Trail](https://www.affectui.com/components/commit-trail) | Pro | No current product use |
| [Compact Breakdown](https://www.affectui.com/components/compact-breakdown) | Pro | Strata · ownership tree and attribution |
| [Conflict Radar](https://www.affectui.com/components/conflict-radar) | Pro | Score · source, phases and diagnostics |
| [Context Compaction](https://www.affectui.com/components/context-compaction) | Pro | No current product use |
| [Context Map](https://www.affectui.com/components/context-map) | Pro | No current product use |
| [Context Menu](https://www.affectui.com/components/context-menu) | MIT | Shell · orientation and route controls |
| [Context Window](https://www.affectui.com/components/context-window) | Pro | No current product use |
| [Cost Waterfall](https://www.affectui.com/components/cost-waterfall) | Pro | History · date query, gaps and checkpoints |
| [Critical Path](https://www.affectui.com/components/critical-path) | Pro | Rails · choose a focal step and trace real dependencies |
| [Data Table](https://www.affectui.com/components/data-table) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Date Picker](https://www.affectui.com/components/date-picker) | MIT | History · date query, gaps and checkpoints |
| [Date Range Picker](https://www.affectui.com/components/date-range-picker) | Pro | History · date query, gaps and checkpoints |
| [Decision Card](https://www.affectui.com/components/decision-card) | Pro | Review · proofs, guards and recovery |
| [Decision Inbox](https://www.affectui.com/components/decision-inbox) | MIT | Review · proofs, guards and recovery |
| [Decision Table](https://www.affectui.com/components/decision-table) | Pro | Review · proofs, guards and recovery |
| [Decision Tree](https://www.affectui.com/components/decision-tree) | Pro | No current product use |
| [Deep Research Progress](https://www.affectui.com/components/deep-research-progress) | Pro | Score · source, phases and diagnostics |
| [Delegate Board](https://www.affectui.com/components/delegate-board) | Pro | No current product use |
| [Dialog](https://www.affectui.com/components/dialog) | MIT | Review · proofs, guards and recovery |
| [Diff Timeline](https://www.affectui.com/components/diff-timeline) | Pro | Score · source, phases and diagnostics |
| [Dropdown Menu](https://www.affectui.com/components/dropdown-menu) | MIT | Shell · orientation and route controls |
| [Dropzone](https://www.affectui.com/components/dropzone) | Pro | No current product use |
| [Email Draft](https://www.affectui.com/components/email-draft) | MIT | No current product use |
| [Empty State](https://www.affectui.com/components/empty-state) | MIT | Review · proofs, guards and recovery |
| [Experiment Card](https://www.affectui.com/components/experiment-card) | Pro | No current product use |
| [Fallback Chain](https://www.affectui.com/components/fallback-chain) | Pro | Rails · choose a focal step and trace real dependencies |
| [Fan-out Grid](https://www.affectui.com/components/fan-out-grid) | Pro | Rails · choose a focal step and trace real dependencies |
| [Filter Menu](https://www.affectui.com/components/filter-menu) | MIT | Fleet · exceptions, filters and portfolio drill-down |
| [Flow Builder](https://www.affectui.com/components/flow-builder) | Pro | Rails · choose a focal step and trace real dependencies |
| [Form Field](https://www.affectui.com/components/form-field) | MIT | History · date query, gaps and checkpoints |
| [Guardrail Funnel](https://www.affectui.com/components/guardrail-funnel) | Pro | Review · proofs, guards and recovery |
| [Handoff Relay](https://www.affectui.com/components/handoff-relay) | Pro | Rails · choose a focal step and trace real dependencies |
| [Handoff Swimlanes](https://www.affectui.com/components/handoff-swimlanes) | Pro | Rails · choose a focal step and trace real dependencies |
| [Hover Card](https://www.affectui.com/components/hover-card) | MIT | Review · proofs, guards and recovery |
| [Icon Button](https://www.affectui.com/components/icon-button) | MIT | Fleet · exceptions, filters and portfolio drill-down |
| [Inline Diff](https://www.affectui.com/components/inline-diff) | Pro | Score · source, phases and diagnostics |
| [Integration Picker](https://www.affectui.com/components/integration-picker) | Pro | No current product use |
| [Integration Settings](https://www.affectui.com/components/integration-settings) | Pro | No current product use |
| [Judge Bracket](https://www.affectui.com/components/judge-bracket) | Pro | No current product use |
| [Kbd](https://www.affectui.com/components/kbd) | MIT | Score · source, phases and diagnostics |
| [KPI Chart](https://www.affectui.com/components/kpi-chart) | Pro | History · date query, gaps and checkpoints |
| [Latency Range](https://www.affectui.com/components/latency-range) | Pro | History · date query, gaps and checkpoints |
| [Memory Graph](https://www.affectui.com/components/memory-graph) | Pro | No current product use |
| [Memory Panel](https://www.affectui.com/components/memory-panel) | Pro | No current product use |
| [Message Actions](https://www.affectui.com/components/message-actions) | MIT | No current product use |
| [Metering Chart](https://www.affectui.com/components/metering-chart) | Pro | History · date query, gaps and checkpoints |
| [Model Picker](https://www.affectui.com/components/model-picker) | Pro | No current product use |
| [Model Router](https://www.affectui.com/components/model-router) | Pro | No current product use |
| [Model Usage](https://www.affectui.com/components/model-usage) | Pro | No current product use |
| [Notification Stack](https://www.affectui.com/components/notification-stack) | MIT | Fleet · exceptions, filters and portfolio drill-down |
| [Number Input](https://www.affectui.com/components/number-input) | MIT | History · date query, gaps and checkpoints |
| [OTP Input](https://www.affectui.com/components/otp-input) | MIT | No current product use |
| [Pagination](https://www.affectui.com/components/pagination) | MIT | Fleet · exceptions, filters and portfolio drill-down |
| [Parallel Attempts](https://www.affectui.com/components/parallel-attempts) | Pro | No current product use |
| [Permission Request](https://www.affectui.com/components/permission-request) | Pro | Review · proofs, guards and recovery |
| [Petri Net](https://www.affectui.com/components/petri-net) | Pro | Rails · choose a focal step and trace real dependencies |
| [Plan vs Actual](https://www.affectui.com/components/plan-vs-actual) | Pro | Score · source, phases and diagnostics |
| [Popover](https://www.affectui.com/components/popover) | MIT | Review · proofs, guards and recovery |
| [Profile Menu](https://www.affectui.com/components/profile-menu) | MIT | Shell · orientation and route controls |
| [Progress Tracker](https://www.affectui.com/components/progress-tracker) | MIT | Review · proofs, guards and recovery |
| [Project Card](https://www.affectui.com/components/project-card) | Pro | No current product use |
| [Prompt Library](https://www.affectui.com/components/prompt-library) | Pro | No current product use |
| [Rate Limit Planner](https://www.affectui.com/components/rate-limit-planner) | Pro | No current product use |
| [Rating](https://www.affectui.com/components/rating) | MIT | No current product use |
| [Reaction Bar](https://www.affectui.com/components/reaction-bar) | MIT | No current product use |
| [Reasoning Summary](https://www.affectui.com/components/reasoning-summary) | Pro | No current product use |
| [Repo Map](https://www.affectui.com/components/repo-map) | Pro | No current product use |
| [Resizable](https://www.affectui.com/components/resizable) | MIT | Score · source, phases and diagnostics |
| [Response Stream](https://www.affectui.com/components/response-stream) | Pro | No current product use |
| [Review Center](https://www.affectui.com/components/review-center) | Pro | Review · proofs, guards and recovery |
| [Root Cause Tree](https://www.affectui.com/components/root-cause-tree) | Pro | Score · source, phases and diagnostics |
| [Run Controls](https://www.affectui.com/components/run-controls) | Pro | Score · source, phases and diagnostics |
| [Run Transit](https://www.affectui.com/components/run-transit) | Pro | Rails · choose a focal step and trace real dependencies |
| [Run Window](https://www.affectui.com/components/run-window) | Pro | No current product use |
| [Running Now](https://www.affectui.com/components/running-now) | Pro | No current product use |
| [Scheduled Runs](https://www.affectui.com/components/scheduled-runs) | Pro | No current product use |
| [Scroll Area](https://www.affectui.com/components/scroll-area) | MIT | Strata · ownership tree and attribution |
| [Segmented Control](https://www.affectui.com/components/segmented-control) | MIT | Integrated |
| [Select](https://www.affectui.com/components/select) | MIT | Fleet · exceptions, filters and portfolio drill-down |
| [Separator](https://www.affectui.com/components/separator) | MIT | Integrated |
| [Setup Guide](https://www.affectui.com/components/setup-guide) | Pro | Score · source, phases and diagnostics |
| [Skeleton](https://www.affectui.com/components/skeleton) | MIT | Score · source, phases and diagnostics |
| [Smart Recommendation](https://www.affectui.com/components/smart-recommendation) | MIT | No current product use |
| [Spinner](https://www.affectui.com/components/spinner) | MIT | Score · source, phases and diagnostics |
| [Stat Card](https://www.affectui.com/components/stat-card) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Stepper Form](https://www.affectui.com/components/stepper-form) | Pro | No current product use |
| [Switch](https://www.affectui.com/components/switch) | MIT | Shell · orientation and route controls |
| [Tag Input](https://www.affectui.com/components/tag-input) | MIT | Shell · orientation and route controls |
| [Text Area](https://www.affectui.com/components/text-area) | MIT | Score · source, phases and diagnostics |
| [Text Field](https://www.affectui.com/components/text-field) | MIT | History · date query, gaps and checkpoints |
| [Thinking Loader](https://www.affectui.com/components/thinking-loader) | MIT | Score · source, phases and diagnostics |
| [Thinking State](https://www.affectui.com/components/thinking-state) | Pro | No current product use |
| [Time Picker](https://www.affectui.com/components/time-picker) | MIT | History · date query, gaps and checkpoints |
| [Tips Panel](https://www.affectui.com/components/tips-panel) | MIT | No current product use |
| [Toaster](https://www.affectui.com/components/toaster) | Pro | Shell · orientation and route controls |
| [Toggle Group](https://www.affectui.com/components/toggle-group) | MIT | Fleet · exceptions, filters and portfolio drill-down |
| [Token Budget](https://www.affectui.com/components/token-budget) | Pro | History · date query, gaps and checkpoints |
| [Token Flow](https://www.affectui.com/components/token-flow) | Pro | History · date query, gaps and checkpoints |
| [Tool Access Map](https://www.affectui.com/components/tool-access-map) | Pro | No current product use |
| [Tool Activity](https://www.affectui.com/components/tool-activity) | Pro | No current product use |
| [Tool Call Card](https://www.affectui.com/components/tool-call-card) | MIT | Review · proofs, guards and recovery |
| [Tool Calls Network](https://www.affectui.com/components/tool-calls-network) | Pro | Rails · choose a focal step and trace real dependencies |
| [Tooltip](https://www.affectui.com/components/tooltip) | MIT | Review · proofs, guards and recovery |
| [Trace Waterfall](https://www.affectui.com/components/trace-waterfall) | Pro | Rails · choose a focal step and trace real dependencies |
| [Tree View](https://www.affectui.com/components/tree-view) | MIT | Strata · ownership tree and attribution |
| [Trend Chart](https://www.affectui.com/components/trend-chart) | Pro | History · date query, gaps and checkpoints |
| [Usage Meter](https://www.affectui.com/components/usage-meter) | Pro | No current product use |
| [Voice Session](https://www.affectui.com/components/voice-session) | Pro | No current product use |
| [Writing Assistant](https://www.affectui.com/components/writing-assistant) | Pro | No current product use |

## Screens

| Item | Access | Workbench fit |
|---|---|---|
| [Agent / Activity](https://www.affectui.com/screens/agent-activity) | Pro | No current product use |
| [Agent / Agents](https://www.affectui.com/screens/agents) | Pro | No current product use |
| [Agent / Executions](https://www.affectui.com/screens/agent-executions) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent / Inbox](https://www.affectui.com/screens/inbox) | Pro | No current product use |
| [Agent / Inbox Board](https://www.affectui.com/screens/agent-inbox-board) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent / Memory](https://www.affectui.com/screens/agent-memory) | Pro | No current product use |
| [Agent / Model Usage](https://www.affectui.com/screens/agent-analytics) | Pro | No current product use |
| [Agent / Orchestration](https://www.affectui.com/screens/agent-orchestration) | Pro | Shell · orientation and route controls |
| [Agent / Permissions](https://www.affectui.com/screens/agent-permissions) | Pro | No current product use |
| [Agent / Run Detail](https://www.affectui.com/screens/agent-run-detail) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Agent / Schedules](https://www.affectui.com/screens/agent-schedules) | Pro | No current product use |
| [Agent / Skills](https://www.affectui.com/screens/agent-skills) | Pro | No current product use |
| [Agent / Tasks](https://www.affectui.com/screens/agent-tasks) | Pro | No current product use |
| [Agent / Thread](https://www.affectui.com/screens/agent-thread) | Pro | No current product use |
| [Agent / Tool Calls](https://www.affectui.com/screens/agent-tool-calls) | Pro | No current product use |
| [Agent / Usage](https://www.affectui.com/screens/agent-usage) | Pro | No current product use |
| [Agent Run / Handoffs](https://www.affectui.com/screens/agent-handoffs) | Pro | No current product use |
| [AI Chat / Agent Run](https://www.affectui.com/screens/ai-chat-agents) | Pro | No current product use |
| [AI Chat / Agents](https://www.affectui.com/screens/agent-chat) | Pro | No current product use |
| [AI Chat / Double Sidebar](https://www.affectui.com/screens/agent-chat-rail) | Pro | No current product use |
| [AI Chat / Overview](https://www.affectui.com/screens/assistant-overview) | Pro | No current product use |
| [AI Chat / Progress](https://www.affectui.com/screens/agent-chat-progress) | Pro | No current product use |
| [AI Chat / Revenue Analyst](https://www.affectui.com/screens/ai-chat-revenue) | Pro | No current product use |
| [AI Chat / Run](https://www.affectui.com/screens/agent-run) | Pro | No current product use |
| [AI Chat / Spend Planner](https://www.affectui.com/screens/ai-chat-spend) | Pro | No current product use |
| [AI Chat / Start](https://www.affectui.com/screens/assistant-home) | Pro | No current product use |
| [AI Chat / Workflow Builder](https://www.affectui.com/screens/ai-chat-workflow) | Pro | No current product use |
| [AI Search / Prompt Explorer](https://www.affectui.com/screens/prompt-explorer) | Pro | No current product use |
| [AI Search / Regions](https://www.affectui.com/screens/brand-regions) | Pro | No current product use |
| [Analytics](https://www.affectui.com/screens/analytics) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [App Shell Flat](https://www.affectui.com/screens/app-shell-flat) | Pro | Shell · orientation and route controls |
| [App Shell Inset](https://www.affectui.com/screens/app-shell) | Pro | Shell · orientation and route controls |
| [CRM](https://www.affectui.com/screens/crm) | Pro | No current product use |
| [Evals](https://www.affectui.com/screens/evals) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Folders / Detail](https://www.affectui.com/screens/folder) | Pro | No current product use |
| [Folders / Overview](https://www.affectui.com/screens/files) | Pro | No current product use |
| [Integrations](https://www.affectui.com/screens/integrations) | Pro | No current product use |
| [Kanban Board](https://www.affectui.com/screens/kanban) | Pro | No current product use |
| [Onboarding](https://www.affectui.com/screens/onboarding) | Pro | No current product use |
| [Onboarding / Brand](https://www.affectui.com/screens/onboarding-brand) | Pro | No current product use |
| [Onboarding / Ready](https://www.affectui.com/screens/onboarding-ready) | Pro | No current product use |
| [Onboarding / Tone](https://www.affectui.com/screens/onboarding-tone) | Pro | No current product use |
| [Onboarding / Website](https://www.affectui.com/screens/onboarding-website) | Pro | No current product use |
| [Settings / Billing](https://www.affectui.com/screens/settings-subscription) | Pro | No current product use |
| [Settings / General](https://www.affectui.com/screens/settings-general) | Pro | No current product use |
| [Settings / Models](https://www.affectui.com/screens/settings-models) | Pro | No current product use |
| [Settings / Notifications](https://www.affectui.com/screens/settings-notifications) | Pro | Shell · orientation and route controls |
| [Settings / Preferences](https://www.affectui.com/screens/settings-preferences) | Pro | Shell · orientation and route controls |
| [Settings / Privacy](https://www.affectui.com/screens/settings-privacy) | Pro | No current product use |
| [Settings / Profile](https://www.affectui.com/screens/settings-profile) | Pro | No current product use |
| [Settings / Security](https://www.affectui.com/screens/settings-security) | Pro | No current product use |
| [Settings / Teams](https://www.affectui.com/screens/settings-members) | Pro | No current product use |
| [Workflow Builder](https://www.affectui.com/screens/workflow-builder) | Pro | Rails · choose a focal step and trace real dependencies |

## Blocks

| Item | Access | Workbench fit |
|---|---|---|
| [Agent Gallery](https://www.affectui.com/blocks/agent-gallery) | Pro | No current product use |
| [Agent Overview](https://www.affectui.com/blocks/agent-overview) | Pro | No current product use |
| [App Directory](https://www.affectui.com/blocks/app-directory) | Pro | No current product use |
| [Client Context](https://www.affectui.com/blocks/client-context) | Pro | No current product use |
| [Invoice & Credit Note](https://www.affectui.com/blocks/invoice-credit) | Pro | No current product use |
| [KPI Board](https://www.affectui.com/blocks/kpi-board) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Live Session](https://www.affectui.com/blocks/live-session) | Pro | No current product use |
| [Logo Marquee](https://www.affectui.com/blocks/logo-marquee) | MIT | No current product use |
| [Metrics Dashboard](https://www.affectui.com/blocks/metrics-dashboard) | Pro | Fleet · exceptions, filters and portfolio drill-down |
| [Mission Control](https://www.affectui.com/blocks/mission-control) | Pro | No current product use |
| [Mission Timeline](https://www.affectui.com/blocks/mission-timeline) | Pro | No current product use |
| [Pricing Plans](https://www.affectui.com/blocks/pricing-plans) | Pro | No current product use |
| [Revenue Chat](https://www.affectui.com/blocks/revenue-chat) | Pro | No current product use |
| [Run Inspector](https://www.affectui.com/blocks/run-inspector) | Pro | Review · proofs, guards and recovery |
| [Task Board](https://www.affectui.com/blocks/task-board) | Pro | No current product use |
| [Testimonial Wall](https://www.affectui.com/blocks/testimonial-wall) | MIT | No current product use |

## Illustrations

| Item | Access | Workbench fit |
|---|---|---|
| [Agent Mode](https://www.affectui.com/illustrations/agent-mode) | Pro | No current product use |
| [Agent Team](https://www.affectui.com/illustrations/agent-team) | MIT | No current product use |
| [Cover Flow](https://www.affectui.com/illustrations/cover-flow) | MIT | Composition study · artwork boundary or transition |
| [DACH Region](https://www.affectui.com/illustrations/region-dach) | MIT | No current product use |
| [Empty Calendar](https://www.affectui.com/illustrations/empty-calendar) | MIT | No current product use |
| [Enrichment Orbit](https://www.affectui.com/illustrations/enrichment-orbit) | MIT | Rails · choose a focal step and trace real dependencies |
| [Frost Cloud](https://www.affectui.com/illustrations/frost-cloud) | MIT | Composition study · artwork boundary or transition |
| [Ghosted Chat](https://www.affectui.com/illustrations/ghosted-chat) | MIT | No current product use |
| [Glass Folder](https://www.affectui.com/illustrations/glass-folder) | Pro | No current product use |
| [Glow Cloud](https://www.affectui.com/illustrations/glow-cloud) | MIT | Composition study · artwork boundary or transition |
| [Glow Keyboard](https://www.affectui.com/illustrations/glow-keyboard) | Pro | No current product use |
| [Inspect Agent Card](https://www.affectui.com/illustrations/inspect-agent-card) | Pro | No current product use |
| [Inspect Composer](https://www.affectui.com/illustrations/inspect-composer) | Pro | No current product use |
| [Integration Beam](https://www.affectui.com/illustrations/integration-beam) | MIT | Rails · choose a focal step and trace real dependencies |
| [Integration Flow](https://www.affectui.com/illustrations/integration-flow) | Pro | Rails · choose a focal step and trace real dependencies |
| [Integration Grid](https://www.affectui.com/illustrations/integration-grid) | MIT | No current product use |
| [Layer Stack](https://www.affectui.com/illustrations/layer-stack) | MIT | Strata · ownership tree and attribution |
| [Lead Sourcing](https://www.affectui.com/illustrations/lead-sourcing) | MIT | No current product use |
| [Logo Cluster](https://www.affectui.com/illustrations/logo-cluster) | MIT | No current product use |
| [Model Menu](https://www.affectui.com/illustrations/model-menu) | Pro | No current product use |
| [Model Orbit](https://www.affectui.com/illustrations/model-orbit) | MIT | Rails · choose a focal step and trace real dependencies |
| [Model Wheel](https://www.affectui.com/illustrations/model-wheel) | MIT | No current product use |
| [Outreach Branches](https://www.affectui.com/illustrations/outreach-branches) | Pro | Rails · choose a focal step and trace real dependencies |
| [Progress Pill](https://www.affectui.com/illustrations/progress-pill) | Pro | No current product use |
| [Project Flow](https://www.affectui.com/illustrations/project-flow) | Pro | Rails · choose a focal step and trace real dependencies |
| [Side Folder](https://www.affectui.com/illustrations/side-folder) | MIT | No current product use |
| [Tab Overload](https://www.affectui.com/illustrations/tab-overload) | MIT | No current product use |
| [Team Invite](https://www.affectui.com/illustrations/team-invite) | MIT | No current product use |
| [Voice Capture](https://www.affectui.com/illustrations/voice-capture) | Pro | No current product use |
| [Voice Orb](https://www.affectui.com/illustrations/voice-orb) | Pro | No current product use |
| [World Map Continental](https://www.affectui.com/illustrations/world-map) | Pro | No current product use |

## Motion

| Item | Access | Workbench fit |
|---|---|---|
| [Blur Crossfade](https://www.affectui.com/motion/blur-crossfade) | Pro | Composition study · artwork boundary or transition |
| [Gradient Floor](https://www.affectui.com/motion/gradient-floor) | Pro | Composition study · artwork boundary or transition |
| [Gradient Text](https://www.affectui.com/motion/gradient-text) | Pro | Composition study · artwork boundary or transition |
| [Grid Background](https://www.affectui.com/motion/grid-background) | MIT | Rails · choose a focal step and trace real dependencies |
| [Number Ticker](https://www.affectui.com/motion/number-ticker) | MIT | Review · proofs, guards and recovery |
| [Shimmer Loader](https://www.affectui.com/motion/shimmer-loader) | MIT | Score · source, phases and diagnostics |
| [Text Reveal](https://www.affectui.com/motion/text-reveal) | MIT | Composition study · artwork boundary or transition |
| [Tilt Card](https://www.affectui.com/motion/tilt-card) | Pro | Composition study · artwork boundary or transition |
