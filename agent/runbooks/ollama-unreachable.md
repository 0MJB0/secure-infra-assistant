# Model server (Ollama) unreachable or slow

## Symptoms
- Gateway logs: `OllamaException`, `Connection refused`, `host.docker.internal:11434`, `Timeout`.
- Requests hang for up to 120 s, then fail.

## Context
Ollama runs on the host, not in Docker, so it is not in `list_services` and the agent cannot restart it.

## Checks
1. `get_logs` on `litellm`: connection refused (Ollama stopped) or timeout (Ollama busy)?
2. Ask the operator to run `ollama ps` on the host: is a model loaded, how much runs on GPU?

## Fix (operator, on the host)
- Stopped: start the Ollama app or `ollama serve`.
- Slow: another model may hold the GPU. `ollama stop <model>` for models that are not used by the gateway.
- Model missing: `ollama pull qwen3:4b-instruct`.
