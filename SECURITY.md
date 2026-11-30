# Security

Scans treat target repositories and scanner output as untrusted. Use an operator-controlled application home and configuration file. Select offline mode when project metadata must stay local. Online matching can send package names and versions to advisory services and registries; online Semgrep runs download rules. Installed plugins run with your permissions.

The dashboard binds to loopback. Keep its SQLite database, reports and source excerpts private. Local processes with access to the dashboard can read results and request scans. Publishing a pull request requires separate CLI authorization. Project tests during worktree validation require explicit opt-in and a suitable Docker environment.

Report a suspected vulnerability privately to the repository maintainers. Include the affected version, interface and observed impact. Remove credentials, private repository names, scan databases and source excerpts from public reports.
