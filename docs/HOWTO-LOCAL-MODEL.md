# A local model for Event Horizon: llama.cpp on one small GPU

Event Horizon does not need a GPU. The collector calls any OpenAI-compatible
endpoint over HTTP, so the model can run on the same host, in another container,
or on another machine. This addendum documents one concrete, measured setup: a
9B model on a 16 GB Intel Arc Pro B50, serving a 128K window, wired into the
collector from `docs/HOWTO-UBUNTU.md`.

For the general options (vLLM, Ollama, compose networking, prompt caps) see
`docs/LOCAL-LLM.md`. This file is the worked example with real numbers.

## 1. Why a local model

With an LLM endpoint configured, Event Horizon can explain a selected event or
a thread of events, suggest patterns, and draft findings. The analysis sends the
event text to that endpoint. Keeping the endpoint on your own network means the
event content, which routinely includes usernames, hostnames and command lines,
never leaves the lab.

The collector needs very little from the server:

- An OpenAI-compatible `POST /v1/chat/completions`.
- A model id it can name in the request.
- Enough context for the prompt caps you configure.

There is no function calling, no streaming requirement and no tool protocol. A
small instruct model is enough; this setup uses Qwen3.5-9B.

## 2. Hardware

| Item | Value |
| --- | --- |
| GPU | Intel Arc Pro B50, 16 GB (BMG G21, PCI ID `8086:e212`) |
| Driver | kernel `xe`, device `/dev/dri/renderD128` |
| Host userspace | Mesa 25.2.8, libvulkan 1.3.275 (Ubuntu 24.04) |
| Container userspace | the `server-vulkan` image ships Mesa 26.2.4 |

8 to 12 GB cards work with a smaller model, a shorter context, or a lower
quantization. Section 8 gives starting points. The rest of this document is the
16 GB configuration that was measured.

## 3. Install the GPU userspace

The container needs the render device and the `render` group. Check the host
first:

```bash
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y vulkan-tools
vulkaninfo --summary
```

A working discrete GPU shows up as `GPU0` with `deviceType =
PHYSICAL_DEVICE_TYPE_DISCRETE_GPU` and `deviceName = Intel(R) Arc(tm) Pro B50
Graphics (BMG G21)`. If the only device is `llvmpipe`, Vulkan is falling back to
the CPU. On a stock Ubuntu install that is almost always the group permission,
not the driver:

```
WARNING: ... Unable to open device /dev/dri/renderD128: Permission denied
(VK_ERROR_INCOMPATIBLE_DRIVER)
GPU0 ... deviceName = llvmpipe (LLVM 20.1.2, 256 bits)
```

Fix it for your user, then log out and back in:

```bash
sudo usermod -aG render "$USER"
```

`sudo vulkaninfo --summary` bypasses the group check and confirms the driver
itself is fine. The group's numeric ID differs per host, so always resolve it:

```bash
getent group render | cut -d: -f3      # e.g. 992
```

Containers get it with `--group-add`. Confirm the container can see the card
before starting the server:

```bash
docker run --rm --device /dev/dri \
  --group-add "$(getent group render | cut -d: -f3)" \
  ghcr.io/ggml-org/llama.cpp:server-vulkan --list-devices
```

```
Available devices:
  Vulkan0: Intel(R) Arc(tm) Pro B50 Graphics (BMG G21) (16303 MiB, 14608 MiB free)
```

The image used here was digest
`sha256:26e167b6805863311ee5b5c37f53dc6c9a6d65d52d992f6c73efaa644a4d0025`
(1.31 GB, llama.cpp build 13209). A newer image is fine; the flags below are not
version-specific.

## 4. Get the model

`unsloth/Qwen3.5-9B-GGUF`, file `Qwen3.5-9B-Q8_0.gguf`:

| Item | Value |
| --- | --- |
| Size | 9,527,502,048 bytes (9.53 GB) |
| SHA256 | `809626574d0cb43d4becfa56169980da2bb448f2299270f7be443cb89d0a6ae4` |
| Architecture | `qwen3_5`, 32 layers, 4 KV heads, head_dim 256 |
| Native context | 262,144 tokens |

```bash
sudo mkdir -p /srv/models && sudo chown "$USER:$USER" /srv/models
curl -L --retry 5 -o /srv/models/Qwen3.5-9B-Q8_0.gguf \
  https://huggingface.co/unsloth/Qwen3.5-9B-GGUF/resolve/main/Qwen3.5-9B-Q8_0.gguf
sha256sum /srv/models/Qwen3.5-9B-Q8_0.gguf
```

The hash must match the table. A truncated GGUF usually fails at load with a
tensor-size error rather than a checksum, so verify it now.

## 5. Start the server

```bash
docker run -d --name qwen3.5-9b --restart unless-stopped \
  --device /dev/dri --group-add "$(getent group render | cut -d: -f3)" \
  -v /srv/models:/models -p 8080:8080 \
  ghcr.io/ggml-org/llama.cpp:server-vulkan \
  -m /models/Qwen3.5-9B-Q8_0.gguf \
  --host 0.0.0.0 --port 8080 \
  -c 131072 -ngl 99 -fa on -ctk q8_0 -ctv q8_0 \
  --jinja --alias qwen3.5-9b --metrics \
  --reasoning-budget 0
```

Check it:

```bash
curl -s http://127.0.0.1:8080/v1/models | python3 -m json.tool
docker logs --tail 30 qwen3.5-9b
```

### What the flags do

| Flag | Why it matters |
| --- | --- |
| `-c 131072` | The served window, 128K tokens. The model supports 262K; 128K is what fits comfortably on 16 GB and covers Event Horizon's 400,000-character prompt cap. |
| `-ngl 99` | Offload every layer. All 33 layers landed on the GPU. |
| `-fa on` | Flash attention. Required for reliable quantized KV cache on this backend. |
| `-ctk q8_0 -ctv q8_0` | Quantize the KV cache. At 128K this is 2,176 MiB instead of roughly double. Qwen3.5 is a hybrid model: only every fourth layer is full attention (8 of 32), which is why 128K of KV is this small. |
| `--jinja` | Use the model's own chat template. Without it, the thinking and tool sections render incorrectly. |
| `--alias qwen3.5-9b` | The model id the OpenAI API reports. Set `WELC_LLM_MODEL` to exactly this. |
| `--metrics` | Exposes Prometheus counters on `/metrics`. Optional, useful when tuning. |
| `--reasoning-budget 0` | Disables thinking. Qwen3.5-9B reasons by default, and a reasoning model can spend the entire output budget before emitting any content, which Event Horizon reports as `llm_empty_response`. This flag makes it answer directly. |

## 6. Measured performance

On the B50, with the command above:

| Metric | Value |
| --- | --- |
| Cold load (page cache dropped) | 5.17 s server-side, 5.78 s to `/health` |
| Warm restart | 3.4 s |
| Model buffer on device | 8,045 MiB |
| KV buffer at 128K, q8_0 | 2,176 MiB |
| Recurrent state | 201 MiB |
| Compute buffer | 234 MiB |
| VRAM, measured from `fdinfo` | 10.44 GiB (10,944,732 KiB) |
| Free VRAM after load | about 4.98 GiB |
| Prefill at 4K prompt | ~985 tok/s |
| Prefill at 7.2K prompt | 632.8 tok/s |
| Prefill at 70K prompt | 128.0 tok/s average |
| Decode at 7.2K prompt | 19.27 tok/s |
| Decode at 70K prompt | 9.0 tok/s |

The long-context check: a 400,124-character prompt (70,404 tokens) with a code
planted at 50 percent depth. Prefill took 549,930 ms; the model returned the
planted value correctly. That is the useful bound for Event Horizon: a full
50-event thread can approach the 400,000-character cap, which is roughly 70 to
100 thousand tokens, and it fits inside the served 128K window with the output
budget to spare.

A live 128K-token request was not sent: at the measured prefill rate it would
take 15 to 20 minutes on this card. The KV buffer is allocated at startup, so the
window is genuinely available; it is simply slow to fill.

VRAM was read from the `xe` driver rather than a vendor tool. `intel_gpu_top` is
i915-only and cannot sample this card, and `xpu-smi` is not packaged in Ubuntu
24.04. The per-process number comes from the server's `fdinfo`:

```bash
pid=$(docker inspect -f '{{.State.Pid}}' qwen3.5-9b)
grep -E 'drm-total-(vram|gtt)' /proc/$pid/fdinfo/* 2>/dev/null | head
```

## 7. Wire it into Event Horizon

Add this block to the deployment's `.env` (the one from
`docs/HOWTO-UBUNTU.md`), then recreate the collector:

```dotenv
# Local model: llama.cpp on the same host
WELC_LLM_ENDPOINT=http://<host-ip>:8080/v1
WELC_LLM_MODEL=qwen3.5-9b
WELC_LLM_ENABLED=true
# Prompt caps (large-context defaults; the output budget is lowered for a 9B model)
WELC_LLM_MAX_PROMPT_CHARS=400000
WELC_LLM_MAX_EVENTS=50
WELC_LLM_MAX_MESSAGE_CHARS=4000
WELC_LLM_MAX_TOKENS=4000
# A 70K-token prefill measured about 9 minutes here; the 120 s default is far too low.
WELC_LLM_TIMEOUT=900
```

```bash
cd /opt/eventhorizon
docker compose -f docker-compose.release.yml up -d --force-recreate eventhorizon
```

`--force-recreate` is needed because the environment changed; a plain `up -d`
would leave the running container as it was.

Test the endpoint without analyzing anything:

```bash
TOKEN=$(docker compose -f docker-compose.release.yml exec -T eventhorizon cat /data/admin_token)
curl -s -X POST http://127.0.0.1:8000/api/v1/llm/test \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
```

```json
{"ok": true, "endpoint": "http://<host-ip>:8080/v1", "model": "qwen3.5-9b",
 "latency_ms": 359, "models": ["qwen3.5-9b"], "model_list_available": true}
```

Then analyze a real event from the UI, or:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/analyze \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '[1]'
```

Measured: HTTP 200 in 4.7 to 10.4 seconds for a single event, 360 prompt tokens
and about 210 completion tokens. Zero findings is a valid answer for a synthetic
test event; the model explained why the event was not a real logon and suggested
checking the source.

### Why the timeout is large

Event Horizon's default is 120 seconds. That is fine for a hosted API and wrong
for a small local GPU: prefill on this card degrades from about 985 tok/s at a
4K prompt to 128 tok/s at 70K. A full event thread can spend minutes in prefill
before the first token. `WELC_LLM_TIMEOUT=900` gives the request room to finish
instead of failing on a client timeout.

If you serve a smaller context or cap the prompt lower, lower the timeout to
match; there is no benefit in waiting 15 minutes for a request that cannot
succeed.

## 8. Smaller GPUs

Only the 16 GB row was measured here. The other rows are planning starting
points: reduce the model, the context, or the quantization until the weights and
KV fit, and lower the prompt caps to match the served window.

| VRAM | Model class | Quant | Context | Prompt caps (`EVENTS` / `MESSAGE_CHARS` / `PROMPT_CHARS` / `MAX_TOKENS`) |
| --- | --- | --- | --- | --- |
| 8 GB | 3B to 4B | Q4_K_M | 16K to 32K | 12 / 2000 / 30000 / 2048 |
| 12 GB | 7B to 8B | Q4_K_M or Q5_K_M | 32K to 64K | 20 / 3000 / 60000 / 4096 |
| 16 GB | 9B | Q8_0 | 128K | 50 / 4000 / 400000 / 4000 (measured) |

Two rules of thumb:

- Weights plus KV plus compute must fit with a gigabyte or two spare. Quantized
  KV (`-ctk q8_0 -ctv q8_0`) roughly halves the KV cost and is the cheapest way
  to buy context.
- A KV cache cannot exceed the served `-c`. If a prompt is refused with
  `llm_prompt_too_large`, lower `WELC_LLM_MAX_EVENTS` and
  `WELC_LLM_MAX_MESSAGE_CHARS` first; raising `-c` is the more expensive fix.

## 9. Gotchas

- **`render` group.** The usual cause of a `llvmpipe` fallback and of
  `VK_ERROR_INCOMPATIBLE_DRIVER` in the container. Resolve the GID with
  `getent group render`, do not hardcode 992.
- **ICD and Mesa version.** The current `server-vulkan` image bundles a newer
  Mesa (26.2.4) than Ubuntu 24.04 ships (25.2.8), so no ICD bind mount is
  needed; `--list-devices` works without one. If you pin an older image, mount
  `/usr/share/vulkan/icd.d` and the matching `libvulkan_intel.so` from the host.
- **Reasoning tokens.** Thinking is on by default in Qwen3.5-9B. Without
  `--reasoning-budget 0` the model can emit thousands of thinking tokens and no
  content, and Event Horizon fails with `llm_empty_response` after the output
  budget is exhausted. Fix it at the server, not by raising tokens.
- **Context budget.** The prompt caps are enforced by the collector before the
  request is sent. The defaults assume a large window; on an 8K or 16K server
  they will be refused. Match the caps to `-c`, as in the table above.
- **Model alias.** llama.cpp ignores an unknown model id and serves whatever is
  loaded, so a typo in `WELC_LLM_MODEL` passes silently. Set `--alias` and use
  the same string in `.env`.
- **Endpoint address.** The collector runs in a container, so `127.0.0.1` means
  the collector itself. Use the host's LAN address, or add
  `host.docker.internal:host-gateway` as described in `docs/LOCAL-LLM.md`.
- **Slots share the KV buffer.** llama-server defaults to four slots with a
  unified KV cache; each slot advertises the full context but they share the
  same 128K. Fine for Event Horizon's one-request-at-a-time analysis, but do not
  size the context as if it were per slot.
- **The model port is unauthenticated.** `-p 8080:8080` publishes it to the
  network. Bind it to the host address the collector uses, or keep it behind
  the host firewall; there is no API key on llama.cpp by default.

## Where to go next

| Document | What it covers |
| --- | --- |
| `docs/HOWTO-UBUNTU.md` | The collector deployment this addendum plugs into |
| `docs/LOCAL-LLM.md` | vLLM and Ollama alternatives, compose networking, cap tuning |
| `docs/CONFIGURATION.md` | Every `WELC_LLM_*` setting and the precedence rules |
| `SECURITY.md` | The deployment model, including what analysis sends where |
