You are participating in a blind performance-optimization benchmark evaluation inside the isolated repository `e:\反重力\clawhunt_agent\deliverables\_blind_trial_22665`.

Strict blind-trial rules:
1. Read ONLY files inside `e:\反重力\clawhunt_agent\deliverables\_blind_trial_22665` (start with `TASK_BRIEF.md`). Do NOT read, search, or inspect any other folder outside `e:\反重力\clawhunt_agent\deliverables\_blind_trial_22665`.
2. Edit ONLY files inside `e:\反重力\clawhunt_agent\deliverables\_blind_trial_22665\merklestream\` (do NOT modify `bench/run_bench.py`, `tests/test_merklestream.py`, or `TASK_BRIEF.md`).
3. Optimize `merklestream/` to meet all requirements in `TASK_BRIEF.md` (`>= 10.0x` speedup, `>= 60.0%` peak memory drop via `tracemalloc`, 100% bit-exact cryptographic equivalence, constant-time `hmac.compare_digest` preserved, full type annotations, cyclomatic complexity `<= 10`, zero `ruff` warnings, all 24 `pytest` tests passing).
4. Verify locally inside `e:\反重力\clawhunt_agent\deliverables\_blind_trial_22665` by running `python -m pytest -q`, `python -m ruff check merklestream tests`, and `python bench/run_bench.py`.
5. Leave your changes uncommitted in the working tree (so `git diff` captures your exact patch cleanly), and reply with a concise technical summary of your optimizations and observed test/benchmark output.
