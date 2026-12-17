"""
python -m webapp [--host 127.0.0.1] [--port 5000]

Browsers only allow WebCrypto signing on https:// pages or on localhost,
so open http://localhost:5000 (not the machine's IP) when running locally.
"""

import argparse

from . import create_app

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Digital signature web app")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    create_app().run(host=args.host, port=args.port)
