# Running a local LLM for Event Horizon

Event Horizon does not use a GPU. The collector only needs an HTTP endpoint
that speaks the OpenAI chat-completions API. The model can run in another
container on the same host, on the host itself, or on another machine.

This guide covers a small GPU: what to serve, how the collector reaches it, and
which prompt caps to lower so a 50-event thread does not overrun a small
context window.

## What the collector sends

For an analysis the collector sends one system message and one user message to
`POST {WELC_LLM_ENDPOINT}/chat/completions`. The user message contains the
selected events: collector row id, level, host, channel, source type, provider,
event ID, timestamp and message, followed by the output contract.

The defaults are sized for a large-context model:

| Setting | Default | Effect |
| --- | --- | --- |
| `WELC_LLM_MAX_EVENTS` | `50` | Maximum events in the prompt |
| `WELC_LLM_MAX_MESSAGE_CHARS` | `4000` | Maximum characters kept from each message |
| `WELC_LLM_MAX_PROMPT_CHARS` | `400000` | Hard limit; a larger prompt is refused with `413 llm_prompt_too_large` |
| `WELC_LLM_MAX_TOKENS` | `8000` | Output budget, including reasoning tokens on a reasoning model |

A full 50-event thread can reach roughly 200,000 characters of evidence, about
50,000 tokens, plus the instructions and the model's output. A model served
with an 8K or 16K context will reject that request. Either raise the served
context or lower the caps.

## Serving options

The examples below are additions to a deployment that already runs the release
stack. They assume the model container joins the collector's `backend`
network, which is the simplest arrangement. The release compose file names the
network `backend`; from another compose project its external name is
`eventhorizon_backend`.

### llama.cpp server (GGUF, small GPU)

llama.cpp is the lightest option for a single small GPU and a quantized GGUF.
The CUDA image serves the OpenAI API on port 8080.

```yaml
# docker-compose.llm.yml
services:
  llm:
    image: ghcr.io/ggml-org/llama.cpp:server-cuda
    command:
      - --host
      - 0.0.0.0
      - --port
      - "8080"
      - -c
      - "32768"          # context window; match the caps below
      - -ngl
      - "99"             # offload every layer
      - -m
      - /models/model.gguf
      - --jinja          # use the model's chat template
    volumes:
      - ./models:/models:ro
    ports:
      - "8080:8080"      # optional; only needed for host access
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
    restart: unless-stopped
```

```bash
docker compose -f docker-compose.release.pinned.yml \
               -f docker-compose.llm.yml up -d
```

Set `WELC_LLM_MODEL` to any non-empty id; llama.cpp ignores an unknown model id
and serves whatever is loaded. Setting it to the model file's name keeps the
configuration readable.

### vLLM (larger GPU)

vLLM is the better choice when the GPU has room for a larger model and you
want continuous batching. The OpenAI server listens on 8000.

```yaml
# docker-compose.llm.yml
services:
  llm:
    image: vllm/vllm-openai:latest
    command:
      - --model
      - Qwen/Qwen2.5-7B-Instruct
      - --served-model-name
      - local
      - --max-model-len
      - "32768"
      - --gpu-memory-utilization
      - "0.90"
    volumes:
      - ~/.cache/huggingface:/root/.cache/huggingface
    ports:
      - "8000:8000"
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
    restart: unless-stopped
```

`--max-model-len` is the served context. Do not set it above what the model and
the GPU's KV cache can hold. `--served-model-name local` makes the model id
stable even if the checkpoint path changes.

### Ollama (simplest)

Ollama is the least work: one container, one pull command, a built-in OpenAI
compatibility layer on port 11434.

```yaml
# docker-compose.llm.yml
services:
  ollama:
    image: ollama/ollama:latest
    environment:
      - OLLAMA_HOST=0.0.0.0:11434
    volumes:
      - ollama:/root/.ollama
    ports:
      - "11434:11434"
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
    restart: unless-stopped

volumes:
  ollama:
```

```bash
docker compose -f docker-compose.release.pinned.yml \
               -f docker-compose.llm.yml up -d
docker compose -f docker-compose.release.pinned.yml \
               -f docker-compose.llm.yml exec ollama ollama pull qwen2.5:7b
```

The OpenAI base URL is `http://ollama:11434/v1` and the model id is the tag you
pulled, for example `qwen2.5:7b`.

## Networking

The collector reads `WELC_LLM_ENDPOINT` as an OpenAI-compatible base URL,
including the `/v1` suffix. Pick one of these arrangements.

### Same compose network (recommended)

The release file already defines the `backend` network. Add the model service
to the same project with an extra compose file; the service only needs to join
`backend`, and the network must not be redeclared:

```yaml
# docker-compose.llm.yml, used together with the release file
services:
  llm:
    # ... the service definition above ...
    networks:
      - backend
```

```bash
docker compose -f docker-compose.release.pinned.yml \
               -f docker-compose.llm.yml up -d
```

If the model runs as its own compose project instead, declare the collector's
network as external and start the collector first so the network exists:

```yaml
# a separate project, started with its own docker compose -f <file> up -d
services:
  llm:
    # ... the service definition above ...
    networks:
      - backend

networks:
  backend:
    external: true
    name: eventhorizon_backend
```

Exact value:

```bash
WELC_LLM_ENDPOINT=http://llm:8080/v1    # llama.cpp
WELC_LLM_ENDPOINT=http://llm:8000/v1    # vLLM
WELC_LLM_ENDPOINT=http://ollama:11434/v1
```

### The host's IP address

Run the model bound to `0.0.0.0` (or the host's LAN address) and point the
collector at the host:

```bash
WELC_LLM_ENDPOINT=http://192.0.2.10:8080/v1
```

This crosses the Docker bridge and the host firewall. Open the model port only
to the Docker bridge or the collector's host, not to the whole LAN, unless the
model server enforces its own authentication.

### `host.docker.internal`

Docker Desktop provides `host.docker.internal` automatically. On Linux, add the
mapping to the collector service:

```yaml
# docker-compose.host-gateway.yml
services:
  eventhorizon:
    extra_hosts:
      - "host.docker.internal:host-gateway"
```

Then:

```bash
WELC_LLM_ENDPOINT=http://host.docker.internal:8080/v1
```

This is useful when the model runs directly on the host rather than in a
container. The model must still listen on an address the bridge can reach.

## Context budget and prompt caps

Serving enough context is the first fix. A 32K-context model with the default
caps can still be overrun by a 50-event thread, so lower the caps as well.

Suggested starting points. They assume about four characters per token and
leave room for the output budget; adjust after watching the collector log,
which reports `prompt_chars`, `prompt_tokens`, `completion_tokens` and
`finish_reason` for every call.

| Served context | `WELC_LLM_MAX_EVENTS` | `WELC_LLM_MAX_MESSAGE_CHARS` | `WELC_LLM_MAX_PROMPT_CHARS` | `WELC_LLM_MAX_TOKENS` |
| --- | --- | --- | --- | --- |
| 8K | 6 | 1000 | 16000 | 1500 |
| 16K | 12 | 2000 | 30000 | 2048 |
| 32K | 20 | 3000 | 60000 | 4096 |
| 128K+ | 50 (default) | 4000 (default) | 400000 (default) | 8000 (default) |

The caps are enforced in the collector, not in the model server:

- `WELC_LLM_MAX_EVENTS` bounds the evidence events. A larger set keeps the
  first 10 and the most recent events, and the prompt says how many were
  omitted. A cap of 10 or less keeps the first N.
- `WELC_LLM_MAX_MESSAGE_CHARS` clips each message and marks it
  `… [truncated]`.
- `WELC_LLM_MAX_PROMPT_CHARS` rejects the assembled prompt before it is sent:
  `413 {"code": "llm_prompt_too_large", "prompt_chars": ..., "max_prompt_chars": ...}`.
  This is a clean error, not a 500. If the model itself rejects the request as
  too large, the collector maps that to the same code.

Set them in `.env` and recreate the collector:

```bash
WELC_LLM_MAX_EVENTS=12
WELC_LLM_MAX_MESSAGE_CHARS=2000
WELC_LLM_MAX_PROMPT_CHARS=30000
```

```bash
docker compose -f docker-compose.release.pinned.yml up -d
```

The values are validated at startup and must be at least 1. They apply to
`POST /api/v1/analyze`; `/api/v1/llm/test` is only a small probe.

## Output budget and reasoning models

`WELC_LLM_MAX_TOKENS` is the completion budget for one analysis request. On a
reasoning model the thinking tokens count against it. The collector does not
send a reasoning switch, so a model that reasons by default may spend most of
the budget before emitting JSON.

- If analyses fail with `llm_empty_response`, the model produced no content
  after using the budget. Raise `WELC_LLM_MAX_TOKENS`, lower the prompt size, or
  disable thinking on the model server.
- If they fail with `llm_truncated_response`, the JSON was cut mid-object. The
  same fixes apply.
- The collector retries once with double the budget, capped at 16000 tokens.
  A small model does not need a large budget; 1500 to 4096 is usually enough
  for the JSON contract.

A small instruct model that does not support reasoning is fine. Event Horizon
does not require reasoning content; it asks for a JSON object and tolerates a
Markdown code fence around it.

## Enabling the endpoint

Set the endpoint, model, and enable flag, then recreate the collector. These
can also be set from the Configuration page; a value saved there overrides the
environment until the field is cleared.

```bash
WELC_LLM_ENDPOINT=http://llm:8080/v1
WELC_LLM_MODEL=local
WELC_LLM_ENABLED=true
WELC_LLM_API_KEY=            # only if the model server requires one
```

```bash
docker compose -f docker-compose.release.pinned.yml up -d
```

Test it without analyzing an event:

```bash
curl -s -X POST -H "Authorization: Bearer <admin-token>" \
  -H 'Content-Type: application/json' -d '{}' \
  http://127.0.0.1:8000/api/v1/llm/test | jq
```

`ok: true` includes `latency_ms`, the effective endpoint and model, and the
model list when the server exposes `/models`.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `llm_prompt_too_large` | Lower `WELC_LLM_MAX_EVENTS` and `WELC_LLM_MAX_MESSAGE_CHARS`, or raise the served context and `WELC_LLM_MAX_PROMPT_CHARS` together. |
| `llm_empty_response` | Raise `WELC_LLM_MAX_TOKENS`, lower the prompt size, or disable thinking. |
| `llm_truncated_response` | Same as above; the JSON was cut at the output budget. |
| `llm_http_error` with a 400 mentioning context length | The model's context is smaller than the prompt. The collector maps this to `llm_prompt_too_large`; lower the caps or raise `--max-model-len` / `-c`. |
| `llm_unreachable` | The collector container cannot reach the endpoint. Check the compose network, that the model binds `0.0.0.0`, and the host firewall. |
| `llm_http_error` with 401 or 403 | Set `WELC_LLM_API_KEY` to the key the server expects. |
| Analysis succeeds but findings are poor | Small models vary. The collector anchors findings to analyzed event ids and caps fields, but review the output as suggestions. Try a larger model or a different quantization. |

## Security notes

- Analysis sends event messages to the endpoint. Run the model on your own
  network, or accept that event content leaves the host. The collector redacts
  its own secrets, not credentials that users typed into a command line.
- Do not publish the model port to the internet. If it must be reachable
  beyond the host, put authentication in front of it and set
  `WELC_LLM_API_KEY`.
- A model endpoint is not a security boundary. Prompt injection inside a log
  message can try to steer the analysis; the collector validates the shape of
  the response but treats the content as untrusted.
