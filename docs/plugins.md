# Adding a connector

Connectors are plugins. Each one implements `eeds_gateway.connectors.base.Connector`:

1. Set `name` and `enabled`.
2. Implement `tools()` and return `ToolSpec` entries only when enabled.
3. Implement `health()`.
4. Register the connector in `build_connectors()` in `src/eeds_gateway/connectors/__init__.py`.
5. Add a config block under `connectors:` in `config.example.yaml`.
6. Put secrets in environment variables, never in YAML.

Every tool must:

- Have a unique name and an LLM-facing description.
- Declare a risk tier: `read`, `safe`, or `destructive`.
- Validate inputs through `ToolParam`.
- Raise `ConnectorError` for expected failures.
- Avoid returning credentials.

## Reserved v1 stubs

These connectors are present as stubs so later work has a place to land. Leave them disabled.

| Connector | Planned role |
| --- | --- |
| `x32` | Behringer X32 over OSC: read mix status, safe mute/scene changes |
| `homeassistant` | Home Assistant: read entities, call allowlisted services |
| `uptimekuma` | Uptime Kuma: read monitor status and incidents |

If a stub is enabled in v1, tool registration fails closed and the process will not start. That is intentional.

## Suggested later tools

### X32 (OSC)

- `x32_status` (read)
- `x32_list_scenes` (read)
- `x32_mute_channel` (safe)
- `x32_recall_scene` (destructive while a service is live)

### Home Assistant

- `ha_get_state` (read)
- `ha_list_entities` (read)
- `ha_call_allowlisted_service` (safe or destructive depending on the service)

### Uptime Kuma

- `kuma_list_monitors` (read)
- `kuma_monitor_status` (read)
