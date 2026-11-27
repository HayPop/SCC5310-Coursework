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
    """Encode an uncompressed QNAME. Provided as a starting point."""
    name = fqdn(name)
    position = 0
    serialisedString = []
    label = ''
    while position != len(name):
        if name[position] != '.':
            label += name[position]
        else:
            serialisedString.append(len(label).to_bytes() + label.encode())
            label = ''
        position += 1

    serialisedString.append(int(0).to_bytes())
    serialisedString_Bytes = b''.join(serialisedString)
    return serialisedString_Bytes
    raise NotImplementedError


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a QNAME from PACKET starting at OFFSET.
    Return the decoded name and the offset of the next byte after the name.
    """
    decodedQNAME_array = []

    while packet[offset] != 0:
        decodedQNAME_array.append(
            (packet[offset:offset + packet[offset]]).decode())
        offset += packet[offset] + 1

    decodedQName = fqdn('.'.join(decodedQNAME_array))

    return (decodedQName, offset + 1)
    raise NotImplementedError


def make_query(msg: DNSMessage) -> bytes:
    """Build a standard UDP DNS query with recursion disabled."""
    header = struct.pack("!HHHHHH", msg.ident, msg.flags,
                         len(msg.questions), len(msg.answers), len(msg.authority), len(msg.additional))
    question = b""
    question += encode_name(msg.questions[0]) + \
        struct.pack("!HH", msg.questions[1], msg.questions[2])
    query = header + question
    return query
    raise NotImplementedError


def query_server(msg: DNSMessage, timeout: float, server: str) -> bytes:
    """Send one UDP query to SERVER and return the raw response bytes."""
    data = make_query(msg)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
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

    response = query_server(msg, timeout, server)
    reply = parse_response(response, msg.ident)
    if reply.ident != msg.ident:
        raise DNSError("unexpected DNS response ID")
    return reply


def parse_response(packet: bytes, expected_id: int):
    """TODO: parse header, question, and all resource-record sections.
    Your parser must support compressed names (RFC 1035 section 4.1.4) in
    owner names and NS, CNAME, and MX RDATA. Return a useful representation
    containing answer, authority, and additional records. Use the supplied
    DNSMessage, DNSQuestion, and DNSRecord classes from dns_model.py.
    """

    ident, flags, questionCount, answerCount, authorityCount, additionalCount = struct.unpack(
        "!HHHHHH", packet[:12])
    questions = []
    answers = []
    authorities = []
    additionals = []
    if expected_id == ident:
        recordStart = 12
        for question in range(questionCount):
            QName, recordStart = decode_name(packet, recordStart)
            QType, QClass = struct.unpack(
                "!HH", packet[recordStart:recordStart + 4])
            questions.append(DNSQuestion(QName, QType, QClass))
            recordStart = recordStart + 4
        for i in range(3):
            if i == 0:
                recordCount = answerCount
            elif i == 1:
                recordCount = authorityCount
            else:
                recordCount = additionalCount

            for record in range(recordCount):
                name, offset = decode_name(packet, recordStart)
                type, answerClass, ttl, rdLength = struct.unpack(
                    "!HHIH", packet[offset: offset + 10])
                rData_start = offset + 10
                rData = ""
                match type:
                    case 1:
                        rData = []
                        i = 0
                        for i in range(4):
                            rData.append(
                                (packet[rData_start:rData_start + i]).decode())
                        rData = fqdn('.'.join(rData))
                    case 2:
                        rData, _ = decode_name(packet, rData_start)
                    case 5:
                        rData, _ = decode_name(packet, rData_start)
                    case 16:
                        pos = rData_start
                        while i < rData_start + rdLength:
                            rData += (packet[pos + 1:pos +
                                      1 + packet[i]]).decode()
                            pos += packet[i] + 1
                    case 15:
                        rData = (struct.unpack("!H", packet[rData_start: rData_start + 2])[0], decode_name(
                            packet, rData_start + 2)[0])
                    case _:
                        rData = packet[rData_start: rData_start + rdLength]
                recordStart = rData_start + rdLength
                if i == 0:
                    answers.append(
                        DNSRecord(name, type, rData, answerClass, ttl))
                elif i == 1:
                    authorities.append(
                        DNSRecord(name, type, rData, answerClass, ttl))
                else:
                    additionals.append(
                        DNSRecord(name, type, rData, answerClass, ttl))
        else:
            raise ValueError("Invalid ID")
        message = DNSMessage(ident, flags, answers, authorities, additionals)
        return message
    raise NotImplementedError


def resolve_iteratively(name: str, qtype: int, root: str, timeout: float = 2.0,
                        trace: bool = False) -> list[DNSRecord]:
    """TODO: resolve NAME iteratively, starting at the ROOT server.

    Follow referrals using glue A records. Handle timeouts and NXDOMAIN/NODATA responses. Return the list of final answer DNSRecord objects.
    With TRACE, print each query and referral step.
    """
    raise NotImplementedError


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
