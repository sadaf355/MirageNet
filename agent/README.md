# MirageNet host agent

See `docs/SENSORS.md` for the full guide. Short version:

```bash
export MIRAGENET_API_KEY=mnk_...        # Sensors > Agent keys (host-bound, shown once)
python miragenet_agent.py --server https://miragenet.example.com --root ./mirage_decoys run
```

Requires Python 3.9+, no third-party packages. Linux gets inotify; other systems fall back to polling (reads may be missed where the OS does not update access times). Run `python -m pytest backend/tests/test_agent_helpers.py` for the helper tests.
