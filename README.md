# nx30flash

Probe and upgrade H3C NX30 routers over Telnet or SSH. Interactive menu plus scriptable commands.

## Install

```
git clone https://github.com/null-voldemort/nx30flash.git
cd nx30flash
pip install .
```

Python 3.9+. SSH routers also need `pip install ".[ssh]"`.

## Configuration

Copy `.env.example` to `.env` and fill in the values you need. Anything left empty is asked for when needed.

| Variable | Description | Default |
|---|---|---|
| `H3C_SSH_USER` | Router username | asked |
| `H3C_SSH_PASS` | Router password | asked |
| `H3C_SSH_PORT` | Shell port | `99` |
| `H3C_SSH_PROTO` | `auto`, `ssh` or `telnet` | `auto` |
| `H3C_IMAGE` | Default firmware, local path or URL | none |
| `H3C_URL` | URL every router downloads from | this PC serves the file |

Firmware images go in `firmware/`.

## Usage

```
nx30flash                                  # interactive menu
nx30flash probe --image firmware/NX30.bin  # analyze an image
nx30flash probe --host 10.0.0.1            # read-only router probe
nx30flash upgrade --image firmware/NX30.bin --hosts-file hosts.txt           # preflight only
nx30flash upgrade --image firmware/NX30.bin --hosts-file hosts.txt --go --yes  # flash
```

Run `nx30flash probe -h` or `nx30flash upgrade -h` for all options.

## Upgrade stages

connect, preflight, download, verify, start flash, go down, flash and boot, check slot.

The first router runs alone as a canary. A failed router stops the rest unless `--keep-going` is set.

## Output

- `upgrade_results_*.csv` per-router results
- `logs/` command trace per run
- `probe_<host>_*.txt` probe reports
- `upgrade_state.json` routers already upgraded per image

## Development

```
pip install -e ".[ssh,dev]"
ruff check .
pytest
```

## License

MIT
