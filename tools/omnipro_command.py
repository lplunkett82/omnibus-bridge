"""Send one CONTROLLER_COMMAND (0x14) to the OmniPro II as an Omni-Link II client.

Only console beeper commands are allowed, so this can't arm, disarm or
switch anything by accident:
    102  enable/disable console beeper  p1: 0=disable 1=enable  p2: console (0=all)
    103  beep console                   p1: beep 0-6            p2: console (0=all)
Command numbers come from jomnilink's CommandMessage table (20P00 not in repo).

Usage:
    python -m tools.omnipro_command --host 192.168.1.33 102 1 0
"""
from __future__ import annotations

import argparse
import asyncio
import struct
import sys

from tools.dialect_probe import (
    BLOCK_SIZE,
    INNER_ACK,
    MSG_APP_DATA,
    MSG_CLIENT_TERM,
    MSG_NEW_SESSION_ACK,
    MSG_NEW_SESSION_REQ,
    MSG_SECURE_ACK,
    MSG_SECURE_REQ,
    ProtocolError,
    _read_outer_encrypted,
    _read_outer_plain,
    build_inner_frame,
    decrypt,
    derive_session_key,
    encrypt,
    load_private_key,
    pack_outer,
    parse_inner_frame,
)

INNER_CONTROLLER_COMMAND = 0x14
ALLOWED_COMMANDS = {102, 103}


async def send_command(host: str, port: int, cmd: int, p1: int, p2: int, timeout: float) -> int:
    key = load_private_key()
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    try:
        writer.write(pack_outer(0, MSG_NEW_SESSION_REQ, b""))
        await writer.drain()
        pkt = await asyncio.wait_for(_read_outer_plain(reader, 7), timeout)
        if pkt.msg_type != MSG_NEW_SESSION_ACK:
            raise ProtocolError(f"expected NEW_SESSION_ACK, got {pkt.msg_type}")
        session_id = pkt.data[2:7]
        session_key = derive_session_key(key, session_id)

        writer.write(pack_outer(1, MSG_SECURE_REQ, encrypt(session_id, session_key, seq=1)))
        await writer.drain()
        hdr = await asyncio.wait_for(reader.readexactly(4), timeout)
        if hdr[2] != MSG_SECURE_ACK:
            raise ProtocolError(f"expected SECURE_ACK, got {hdr[2]}")
        ct = await asyncio.wait_for(reader.readexactly(BLOCK_SIZE), timeout)
        if decrypt(ct, session_key, int.from_bytes(hdr[:2], "big"))[:5] != session_id:
            raise ProtocolError("session_id mismatch, wrong keys?")

        inner = build_inner_frame(INNER_CONTROLLER_COMMAND, struct.pack(">BBH", cmd, p1, p2))
        writer.write(pack_outer(2, MSG_APP_DATA, encrypt(inner, session_key, seq=2)))
        await writer.drain()
        _, plaintext = await asyncio.wait_for(_read_outer_encrypted(reader, session_key), timeout)
        inner_type, _ = parse_inner_frame(plaintext)
        reply = "ACK" if inner_type == INNER_ACK else f"reply 0x{inner_type:02X}"
        print(f"cmd={cmd} p1={p1} p2={p2}: {reply}")
        return 0 if inner_type == INNER_ACK else 1
    finally:
        try:
            writer.write(pack_outer(0, MSG_CLIENT_TERM, b""))
            await writer.drain()
        except Exception:
            pass
        writer.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=4369)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("cmd", type=int)
    parser.add_argument("p1", type=int)
    parser.add_argument("p2", type=int)
    args = parser.parse_args()
    if args.cmd not in ALLOWED_COMMANDS:
        parser.error(f"cmd {args.cmd} not allowed; only {sorted(ALLOWED_COMMANDS)}")
    return asyncio.run(send_command(args.host, args.port, args.cmd, args.p1, args.p2, args.timeout))


if __name__ == "__main__":
    sys.exit(main())
