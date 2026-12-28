## Summary
<!-- Briefly describe what this PR changes and why. -->

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Documentation / boilerplate
- [ ] Refactor / performance

## Checklist
- [ ] Ran `python3 -m py_compile $(find backend/app scripts -name '*.py')`
- [ ] Ran `cd frontend && npx tsc --noEmit`
- [ ] Confirmed no `.env`, `data/*.db`, or `*.joblib` files are staged
- [ ] Preserved backward compatibility for `POST /api/ingest` and `scripts/live_honeypot_sensor.py`

