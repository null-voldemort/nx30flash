import sys

USAGE = """usage: nx30flash [probe | upgrade] [options]

  (no arguments)   interactive menu
  probe   ...      read-only device probe and/or firmware image analysis
  upgrade ...      scripted preflight or flash of one or more routers

Run 'nx30flash probe -h' or 'nx30flash upgrade -h' for the options.
"""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if not argv:
            from nx30flash.interactive.menu import main as menu_main

            return menu_main()
        cmd, rest = argv[0], argv[1:]
        if cmd == "probe":
            from nx30flash.cli.probe_cmd import main as probe_main

            return probe_main(rest)
        if cmd == "upgrade":
            from nx30flash.cli.upgrade_cmd import main as upgrade_main

            return upgrade_main(rest)
        if cmd in ("-h", "--help", "help"):
            print(USAGE)
            return 0
        if cmd in ("-V", "--version"):
            from nx30flash import __version__

            print(f"nx30flash {__version__}")
            return 0
        print(USAGE, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print()
        return 130
