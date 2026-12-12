# Contributing to OpsSentinel MCP

1. Fork the repository and create a feature branch.
2. Install dependencies inside `app/`:
   ```bash
   cd app && npm install
   ```
3. Run code quality and automated tests before opening a PR:
   ```bash
   npm run lint
   node --check public/app.js
   npm test
   ```
4. Validate Docker Compose configuration:
   ```bash
   docker compose -f compose.yaml config --quiet
   ```
5. Follow the DevSecOps baseline: keep containers non-root, preserve CSP rules (no inline scripts or styles), and ensure every state transition emits an audit log entry.
