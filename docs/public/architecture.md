# StackParity architecture

StackParity has two entry points into the same analysis engine. The CLI runs in your terminal. The optional localhost dashboard serves React through Starlette and uses the same scan and remediation records.

## Scan and review flow

```mermaid
flowchart TD
    CLI["CLI"] --> Scan["Scan orchestrator"]
    Dashboard["Local dashboard"] --> Scan
    Scan --> Discover["Discover files and build the inventory"]
    Discover --> Graph["Build the dependency graph"]
    Graph --> Advisories["Match advisories and collect evidence"]
    Graph --> Signals["Check source, history, configuration, and CI"]
    Advisories --> Assemble["Score risk, propose fixes, and assemble results"]
    Signals --> Assemble
    Assemble --> Store["Store the scan and generated artifacts"]
    Store --> View["Build the shared reporting view"]
    View --> Review["Review in the CLI or dashboard"]
    Review -->|Approved candidates| Validate["Validate in a temporary Git worktree"]
    Validate -->|Explicit confirmation| Apply["Apply locally or publish a pull request"]
    classDef entry fill:#075985,color:#fff,stroke:#38bdf8
    classDef review fill:#5b21b6,color:#fff,stroke:#a78bfa
    class CLI,Dashboard entry
    class Review,Validate,Apply review
```

## Records and coverage

The engine saves scans to SQLite and writes generated artifacts to the configured store. Both interfaces use the shared reporting view for coverage and counts. The dependency graph retains its topology while the dashboard limits how many nodes it draws at once.

Failed or skipped checks surface through stage outcomes, limitations, and coverage. Independent checks can continue after a stage fails. Cancellation is checked at stage boundaries. See [Supported ecosystems](support-matrix.md) for file and feature support.

## Where to go next

- [Engineering guide](../engineering/README.md) for the source map and implementation notes.
- [Scan pipeline and agents](../engineering/pipeline-and-agents.md) for stage order and failure handling.
- [API and data contracts](api-contracts.md) for the saved result and dashboard routes.
- [Remediation and pull requests](remediation-and-prs.md) for user-facing validation and approval behavior.
