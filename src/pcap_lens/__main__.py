"""Module entrypoint for `python -m pcap_lens`."""

import sys

from pcap_lens.cli import main

if __name__ == "__main__":
    sys.exit(main())
