# Contributing to adk-memshield

Thanks for helping improve adk-memshield. Bug reports, policy hardening and new tests are all welcome.

## Development setup

You need Python 3.11+ and PostgreSQL 16 with `pgvector`. The tests and benchmark expect the database on `localhost:54329`.

```bash
git clone https://github.com/aalishan001/adk-memshield.git
cd adk-memshield
docker compose -p adk-memshield up -d db
pip install -e ".[dev]"
pytest -v
python benchmarks/run_memleak_eval.py
```

Or run inside the Compose runner image:

```bash
docker compose -p adk-memshield run --rm test pytest -v
```

`docker compose` applies `sql/01_schema.sql` (production) and `sql/02_benchmark_baseline.sql` (benchmark-only, no RLS) on first start. Schema changes require recreating this project's volume: `docker compose -p adk-memshield down -v`.

## Picking an issue

- You don't need to be assigned. Pick an open issue, say in a comment that you're on it, and start.
- If someone already has an open pull request for that issue, talk to them in the issue before starting your own.
- Take one issue at a time and finish it before picking the next.
- New here? Start with an issue labelled `good first issue`, and get the tests passing locally first (see Development setup).

## Guidelines

- **RLS policy changes** in `sql/01_schema.sql` need a test in `tests/test_rls_isolation.py` that fails without the change. Cover `SELECT`, `INSERT`, `UPDATE` and `DELETE` where relevant.
- **Defense in depth:** keep the application-layer filter in `MemShieldMemoryService.search_memory` aligned with the RLS `SELECT` policy.
- **Identity** must only come from call arguments and `MemShieldConfig`, never from caller-supplied metadata.
- **Benchmark claims** in the README must come from `benchmarks/run_memleak_eval.py` output you can reproduce. Do not tune queries or lures to reach a target number.
- Keep the public API compatible with `google.adk.memory.base_memory_service.BaseMemoryService`.

## Pull requests

Run `pytest -v` and the benchmark before opening a PR, and describe the threat or behaviour the change addresses.

## Using AI tools

AI coding tools are allowed. You're responsible for everything you submit:

- Understand every line of your change and be ready to explain it in review. A pull request you can't explain may be closed.
- Run the tests yourself and paste real output. Never paste benchmark or evaluation numbers you didn't produce.
- Don't list an AI tool as a commit author or co-author (no `Co-Authored-By` trailers for tools).
- Write your own issue comments, pull request descriptions and replies to review. Review is a conversation with you, so it should be in your words.

## Reviews

- Expect a first response on issues and pull requests within 3 working days. If it's been longer, a short comment on the pull request is the right nudge.
- Keep discussion in issues and pull requests so others can follow along. Please don't send private messages unless you've been asked to.

## Reporting security issues

Please do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).

## Code of conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). To report a problem, see its Reporting section.
