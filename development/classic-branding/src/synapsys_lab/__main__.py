"""Explicit local commands; normal startup never displays credentials."""

import argparse

from .config import DEFAULT_CONFIG
from .host import run
from .local_auth import read_access_code


def main(argv=None):
    parser = argparse.ArgumentParser(prog="synapsys-lab")
    parser.add_argument("command", nargs="?", choices=("serve", "access-code"), default="serve")
    args = parser.parse_args(argv)
    if args.command == "access-code":
        try:
            code = read_access_code(DEFAULT_CONFIG.state_path().parent)
        except (OSError, RuntimeError, UnicodeError):
            parser.exit(1, "Código local no disponible. Inicia serve para preparar esta instalación.\n")
        print(code)
        return
    run()


if __name__ == "__main__":
    main()
