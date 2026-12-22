#!/usr/bin/env python3
"""Run CTFX from a source checkout: ``python ctfx.py doctor``.

``import ctfx`` resolves to the ``ctfx/`` package, which Python prefers over this file.
"""

from ctfx.cli.main import main

if __name__ == "__main__":
    main()
