#!/usr/bin/env python3
"""Student starter code: implement an iterative DNS resolver."""
from __future__ import annotations

import argparse
import random
import socket
import struct
import sys

from dns_model import DNSMessage, DNSQuestion, DNSRecord

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16}
IN = 1


class DNSError(RuntimeError):
    pass


def fqdn(name: str) -> str:
    return name.rstrip(".").lower() + "."


def encode_name(name: str) -> bytes:
    """Encode a domain name into DNS wire format."""
    name = name.rstrip(".")

    if not name:
        return b"\x00"

    result = bytearray()

    for label in name.split("."):
        label_bytes = label.encode("ascii")

        if len(label_bytes) > 63:
            raise DNSError("DNS label is longer than 63 bytes")

        result.append(len(label_bytes))
        result.extend(label_bytes)

    result.append(0)
    return bytes(result)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name, following compression pointers when present."""
    labels = []
    pos = offset
    next_offset = None
    visited = set()

    while True:
        if pos >= len(packet):
            raise DNSError("DNS name extends beyond the packet")

        length = packet[pos]

        # A pointer uses the two high bits set to 1 and is two bytes long.
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(packet):
                raise DNSError("truncated DNS compression pointer")

            pointer = ((length & 0x3F) << 8) | packet[pos + 1]

            if pointer >= len(packet):
                raise DNSError("DNS compression pointer is outside the packet")
            if pointer in visited:
                raise DNSError("DNS compression pointer loop detected")

            visited.add(pointer)

            # The caller continues after the pointer in the original name.
            if next_offset is None:
                next_offset = pos + 2

            pos = pointer
            continue

        # The two high bits are reserved for pointer encoding.
        if length & 0xC0:
            raise DNSError("invalid DNS label length")

        pos += 1

        if length == 0:
            if next_offset is None:
                next_offset = pos
            break

        end = pos + length
        if end > len(packet):
            raise DNSError("DNS label extends beyond the packet")

        try:
            labels.append(packet[pos:end].decode("ascii"))
        except UnicodeDecodeError as exc:
            raise DNSError("DNS label is not valid ASCII") from exc

        pos = end

    if not labels:
        return ".", next_offset

    return ".".join(labels) + ".", next_offset


def make_query(msg: DNSMessage) -> bytes:
    """Build a DNS query packet with recursion disabled."""
    if len(msg.questions) != 1:
        raise DNSError("a DNS query must contain exactly one question")

    question = msg.questions[0]

    # Header: ID, FLAGS, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    # FLAGS=0 means recursion desired (RD) is off.
    header = struct.pack(
        "!HHHHHH",
        msg.ident,
        0,
        1,
        0,
        0,
        0
    )

    qname = encode_name(question.name)
    qtype_and_class = struct.pack("!HH", question.type, question.cls)

    return header + qname + qtype_and_class


def query_server(msg: DNSMessage, timeout: float, server: str) -> bytes:
    """Send one UDP query to SERVER and return the raw response bytes."""
    data = make_query(msg)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(data, (server, 53))
        response, _ = sock.recvfrom(4096)
    return response


def query(server: str, name: str, qtype: int, timeout: float, ident: int = -1) -> DNSMessage:
    """Send ONE query for NAME and QTYPE to SERVER and return the parsed reply.

    Recursion desired is off. If IDENT is -1 a random identifier is used.
    """
    if ident == -1:
        ident = random.randrange(0, 65536)
    msg = DNSMessage(ident=ident, flags=0, questions=[
                     DNSQuestion(fqdn(name), qtype)])

    response = None

    for attempt in range(3):
        try:
            response = query_server(msg, timeout, server)
            break
        except socket.timeout:
            if attempt == 2:
                raise

    reply = parse_response(response, msg.ident)

    if reply.ident != msg.ident:
        raise DNSError("unexpected DNS response ID")
    return reply


def _parse_record(packet: bytes, offset: int) -> tuple[DNSRecord, int]:
    """Parse one DNS resource record and return it with the next offset."""
    # NAME
    name, offset = decode_name(packet, offset)

    # TYPE, CLASS, TTL, RDLENGTH
    if offset + 10 > len(packet):
        raise DNSError("truncated DNS resource record header")

    rtype, rclass, ttl, rdlength = struct.unpack_from(
        "!HHIH", packet, offset
    )
    offset += 10

    rdata_start = offset
    rdata_end = rdata_start + rdlength

    if rdata_end > len(packet):
        raise DNSError("truncated DNS resource record data")

    # Parse the RDATA according to its record type.
    if rtype == 1 and rdlength == 4:  # A
        value = socket.inet_ntoa(packet[rdata_start:rdata_end])

    elif rtype in (2, 5):  # NS or CNAME
        value, next_offset = decode_name(packet, rdata_start)
        if next_offset > rdata_end:
            raise DNSError("domain name extends beyond record data")

    elif rtype == 15 and rdlength >= 3:  # MX
        preference = struct.unpack_from("!H", packet, rdata_start)[0]
        mail_server, next_offset = decode_name(packet, rdata_start + 2)
        if next_offset > rdata_end:
            raise DNSError("MX name extends beyond record data")
        value = (preference, mail_server)

    elif rtype == 16:  # TXT
        chunks = []
        pos = rdata_start

        while pos < rdata_end:
            chunk_length = packet[pos]
            pos += 1
            chunk_end = pos + chunk_length

            if chunk_end > rdata_end:
                raise DNSError("truncated TXT record data")

            chunks.append(packet[pos:chunk_end].decode(
                "utf-8", errors="replace"))
            pos = chunk_end

        value = "".join(chunks)

    else:
        # Keep unhandled record data as bytes.
        value = packet[rdata_start:rdata_end]

    record = DNSRecord(
        name=name,
        type=rtype,
        value=value,
        cls=rclass,
        ttl=ttl,
    )

    return record, rdata_end


def parse_response(packet: bytes, expected_id: int):
    """Parse a DNS response packet into a DNSMessage."""
    if len(packet) < 12:
        raise DNSError("DNS packet is shorter than the 12-byte header")

    ident, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(
        "!HHHHHH", packet, 0
    )

    if ident != expected_id:
        raise DNSError("unexpected DNS response ID")

    offset = 12
    questions = []

    for _ in range(qdcount):
        name, offset = decode_name(packet, offset)

        if offset + 4 > len(packet):
            raise DNSError("truncated DNS question")

        qtype, qclass = struct.unpack_from("!HH", packet, offset)
        offset += 4
        questions.append(DNSQuestion(name, qtype, qclass))

    answers = []
    for _ in range(ancount):
        record, offset = _parse_record(packet, offset)
        answers.append(record)

    authority = []
    for _ in range(nscount):
        record, offset = _parse_record(packet, offset)
        authority.append(record)

    additional = []
    for _ in range(arcount):
        record, offset = _parse_record(packet, offset)
        additional.append(record)

    return DNSMessage(
        ident=ident,
        flags=flags,
        questions=questions,
        answers=answers,
        authority=authority,
        additional=additional,
    )


def resolve_iteratively(name: str, qtype: int, root: str, timeout: float = 2.0,
                        trace: bool = False) -> list[DNSRecord]:
    """Resolve NAME iteratively, starting at ROOT."""
    name = fqdn(name)
    current_servers = [root]
    visited = set()

    qtype_name = next(
        (type_name for type_name, type_id in QTYPE.items() if type_id == qtype),
        str(qtype)
    )

    # Limit referral depth in case the server data contains a loop.
    for _ in range(20):
        followed_referral = False
        last_error = None

        for server in current_servers:
            query_key = (server, name, qtype)
            if query_key in visited:
                continue
            visited.add(query_key)

            if trace:
                print(f"Query {server}: {name} {qtype_name}")

            try:
                reply = query(server, name, qtype, timeout)
            except socket.timeout:
                last_error = f"server {server} timed out"
                if trace:
                    print(f"Timeout from {server}")
                continue

            if reply.rcode == 3:
                raise DNSError(f"NXDOMAIN: {name} does not exist")

            if reply.rcode != 0:
                last_error = f"server {server} returned RCODE {reply.rcode}"
                if trace:
                    print(last_error)
                continue

            # An answer section means we reached a server with the requested data.
            if reply.answers:
                return reply.answers

            # No answer and no NS referral means NOERROR with no requested data.
            ns_records = [
                record for record in reply.authority
                if record.type == QTYPE["NS"]
            ]
            if not ns_records:
                return []

            # Glue is an A record in the additional section whose owner name
            # matches one of the NS names in the referral.
            glue_by_name = {}
            for record in reply.additional:
                if record.type == QTYPE["A"]:
                    glue_by_name.setdefault(fqdn(record.name), []).append(
                        record.value
                    )

            next_servers = []
            missing_glue = []

            for ns_record in ns_records:
                ns_name = fqdn(ns_record.value)
                addresses = glue_by_name.get(ns_name, [])

                if not addresses:
                    missing_glue.append(ns_name)
                else:
                    next_servers.extend(addresses)

            if missing_glue:
                message = "Referral has no glue A record for: " + ", ".join(
                    missing_glue
                )
                print(f"Warning: {message}")

            # Remove duplicate addresses while preserving order.
            next_servers = list(dict.fromkeys(next_servers))

            if not next_servers:
                raise DNSError(
                    "referral has no usable glue addresses; "
                    "check the delegated name server records"
                )

            if trace:
                print(
                    f"Referral from {server}: querying next server(s) "
                    f"{', '.join(next_servers)}"
                )

            current_servers = next_servers
            followed_referral = True
            break

        if not followed_referral:
            if last_error:
                raise DNSError(f"resolution stopped: {last_error}")
            raise DNSError("resolution stopped: no unvisited name server")

    raise DNSError("too many DNS referrals")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("type", choices=QTYPE)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--server", metavar="ADDRESS",
                        help="send one query to this server")
    target.add_argument("--root", metavar="ADDRESS",
                        help="resolve iteratively, starting at this root server")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--trace", action="store_true",
                        help="print each resolution step (only with --root)")
    args = parser.parse_args()

    try:
        if args.server:
            response = query(args.server, args.name,
                             QTYPE[args.type], args.timeout)
            print(str(response))
        else:
            records = resolve_iteratively(
                args.name, QTYPE[args.type], args.root, args.timeout, args.trace)
            answer = DNSMessage(0, 0x8000, [DNSQuestion(fqdn(args.name), QTYPE[args.type])],
                                answers=records)
            print(str(answer))

    except DNSError as e:
        print(f"DNS error: {e}")
        return 1
    except socket.timeout:
        print("Query timed out")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
