# Exposure Stage 1

## Build and run

```sh
docker build -t exposure-stage1 ./stage-1
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
```

The service listens on `$PORT` (default 8080) and serves HTTP.
State is persisted to `/data/state.db` inside the container; mount a volume at `/data` to keep state across container restarts.
