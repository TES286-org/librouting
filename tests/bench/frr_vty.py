"""Read one FRR reply from the benchmark's private Unix socket."""

import argparse
from io import BytesIO
from pathlib import Path
import socket
import sys
import time
from typing import BinaryIO


def copy_vty_reply(stream: socket.socket, deadline: float, output: BinaryIO) -> None:
    # FRR's lib/vty.c vtysh_read appends three NUL bytes and a status
    # byte. Preserve split trailers and stream the body as it arrives.
    trailer = b""
    while (remaining := deadline - time.monotonic()) > 0:
        stream.settimeout(remaining)
        chunk = stream.recv(65536)
        if not chunk:
            raise OSError("FRR closed the VTY socket before the reply ended")
        if trailer:
            trailer += chunk
        else:
            body, delimiter, status = chunk.partition(b"\0")
            output.write(body)
            trailer = delimiter + status
        if len(trailer) >= 4:
            if trailer[:3] != b"\0\0\0" or len(trailer) != 4:
                raise OSError("invalid FRR VTY reply trailer")
            if trailer[3] != 0:
                raise OSError(f"FRR VTY command returned status {trailer[3]}")
            return
    raise TimeoutError("FRR VTY reply timed out")


def query(
    endpoint: str, command: bytes, timeout: float, output: BinaryIO, *, enable: bool = False
) -> None:
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(timeout)
        stream.connect(endpoint)
        if enable:
            stream.settimeout(max(0, deadline - time.monotonic()))
            stream.sendall(b"enable\0")
            copy_vty_reply(stream, deadline, BytesIO())
        stream.settimeout(max(0, deadline - time.monotonic()))
        stream.sendall(command + b"\0")
        copy_vty_reply(stream, deadline, output)


def summary(endpoint: str, timeout: float) -> bytes:
    output = BytesIO()
    query(endpoint, b"show bgp ipv4 unicast summary json", timeout, output)
    return output.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint")
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--deadline", type=int, required=True)
    args = parser.parse_args()
    if args.deadline <= 0:
        parser.error("--deadline must be positive")

    partial = args.snapshot.with_suffix(args.snapshot.suffix + ".partial")
    try:
        with partial.open("xb") as output:
            query(args.endpoint, b"show bgp ipv4 unicast detail json", args.deadline, output)
        partial.replace(args.snapshot)
    except OSError as error:
        print(f"FRR selected-path capture: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
