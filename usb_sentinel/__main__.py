"""Allow running USB Sentinel via `python -m usb_sentinel`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
