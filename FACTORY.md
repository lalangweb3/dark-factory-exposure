# Factory design

Four Band seats, opencode/big-pickle, separate cwd, one room 401ba02f-498d-41a0-bbde-26b72298d57d, mention dispatch, handoffs in room.

## Cost
USD 0 free tier. Antigravity quota exhausted (reset ~51h); opencode free limit hit in verification (retry ~71m).

## Bad results caught
- Spawn without acp hung; fixed wrapper.
- Builder sample 2 failed, iterated to 8 passed, handoff 01:57 UTC.
- Verifier final blocked by free limit; smoke py_compile OK, GET /health 200.

## Stage reached
stage-1 app.py Dockerfile RUN.md
