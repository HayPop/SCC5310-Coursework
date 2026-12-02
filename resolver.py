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
        if packet[offset] & 0xC0 != 192:
            decodedQNAME_array.append(
                (packet[offset + 1:offset + 1 + packet[offset]]).decode())
            offset += packet[offset] + 1
        else:
            pointer = ((packet[offset] & 0x3F)
                       << 8) + packet[offset + 1]
            if pointer >= len(packet):
                raise ValueError("Pointer exceeds packet length")
            elif pointer == offset:
                raise ValueError("Pointer points to itself")
            else:
                decodedQName, _ = decode_name(packet, pointer)
                decodedQNAME_array.append(decodedQName)
                return (fqdn('.'.join(decodedQNAME_array)), offset + 2)
    decodedQName = fqdn('.'.join(decodedQNAME_array))

    return (decodedQName, offset + 1)
    raise NotImplementedError


def make_query(msg: DNSMessage) -> bytes:
    """Build a standard UDP DNS query with recursion disabled."""
    header = struct.pack("!HHHHHH", msg.ident, msg.flags,
                         len(msg.questions), len(msg.answers), len(msg.authority), len(msg.additional))
    question = b""
    for q in range(len(msg.questions)):
        question += encode_name(msg.questions[q].name)
        question += struct.pack("!HH",
                                msg.questions[q].type, msg.questions[q].cls)
        query = header + question
    return query
    raise NotImplementedError


def query_server(msg: DNSMessage, timeout: float, server: str) -> bytes:
    """Send one UDP query to SERVER and return the raw response bytes."""
    data = make_query(msg)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for tries in range(4):
            try:
                sock.sendto(data, (server, 53))
                response, _ = sock.recvfrom(4096)
                return response
            except TimeoutError:
                pass
        raise TimeoutError(
            "No response after 4 attempts at communicating with server")


def query(server: str, name: str, qtype: int, timeout: float, ident: int = -1) -> DNSMessage:
    """Send ONE query for NAME and QTYPE to SERVER and return the parsed reply.

    Recursion desired is off.
    If IDENT is -1 a random identifier is used.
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
        "!HHHHHH", packet[:12])  # Unpack the header
    questions = []
    answers = []
    authorities = []
    additionals = []
    if expected_id == ident:
        offset = 12  # Starting position of question section
        for question in range(questionCount):  # Loop through each question
            QName, offset = decode_name(packet, offset)
            QType, QClass = struct.unpack(
                "!HH", packet[offset:offset + 4])
            questions.append(DNSQuestion(QName, QType, QClass))
            offset = offset + 4
        for i in range(3):  # Loop through each section
            if i == 0:
                recordCount = answerCount
            elif i == 1:
                recordCount = authorityCount
            else:
                recordCount = additionalCount

            # Loop through each record in the current sections
            for record in range(recordCount):
                name, offset = decode_name(packet, offset)
                type, rClass, ttl, rdLength = struct.unpack(
                    "!HHIH", packet[offset: offset + 10])
                rData_start = offset + 10
                rData = ""
                match type:
                    case 1:
                        rData = []
                        pos = 0
                        for pos in range(4):
                            rData.append(
                                (str(packet[rData_start + pos])))
                        rData = '.'.join(rData)
                    case 2:
                        rData, _ = decode_name(packet, rData_start)
                    case 5:
                        rData, _ = decode_name(packet, rData_start)
                    case 16:
                        pos = rData_start
                        while pos < rData_start + rdLength:
                            rData += (packet[pos + 1:pos +
                                             1 + packet[pos]]).decode()
                            pos += packet[pos] + 1
                    case 15:
                        rData = (struct.unpack("!H", packet[rData_start: rData_start + 2])[0], decode_name(
                            packet, rData_start + 2)[0])
                    case _:
                        rData = packet[rData_start: rData_start + rdLength]
                offset = rData_start + rdLength
                if i == 0:  # Check which record to contruct
                    answers.append(
                        DNSRecord(name, type, rData, rClass, ttl))
                elif i == 1:
                    authorities.append(
                        DNSRecord(name, type, rData, rClass, ttl))
                else:
                    additionals.append(
                        DNSRecord(name, type, rData, rClass, ttl))
    else:
        raise ValueError("Invalid ID")
    message = DNSMessage(ident, flags, questions, answers,
                         authorities, additionals)
    return message
    raise NotImplementedError


def resolve_iteratively(name: str, qtype: int, root: str, timeout: float = 2.0,
                        trace: bool = False) -> list[DNSRecord]:
    """TODO: resolve NAME iteratively, starting at the ROOT server.

    Follow referrals using glue A records. Handle timeouts and NXDOMAIN/NODATA responses. Return the list of final answer DNSRecord objects.
    With TRACE, print each query and referral step.
    """

    reply = query(root, name, qtype, timeout)  # Query root server
    nameServer = ''
    for server in range(4):
        # Initialise loop to loop check all 4 servers
        glueIP = ''
        referrals = []
        if reply.flags & 0xF != 3:  # Check if name exists
            if ((reply.flags & 0xF) == 0) and (len(reply.answers) == 0):
                for i in range(len(reply.authority)):  # Loop through authority records
                    # Check if authority record has a glue record
                    for j in range(len(reply.additional)):
                        print(
                            f"{reply.authority[i].value} and {reply.additional[j].name}")
                        print(reply.authority[i].value ==
                              reply.additional[j].name)
                        # Store referrals for terminal output
                        referrals.append(reply.additional[i].value)
                        # Valid glue record
                        if (reply.authority[i].value == reply.additional[j].name) and (reply.additional[j].value is not None) and (glueIP == '') and reply.additional[j].type == 1:
                            # Store the glue record's IP
                            nameServer = reply.additional[j].name
                            glueIP = reply.additional[i].value
                            # print(f"{nameServer}, YES")
                        else:
                            raise DNSError(
                                f"missing glue for {reply.authority[i].name}, {reply.additional[j].name} has no address in the referral")
                if trace == True:
                    print(f"REFERRALS: {referrals} \n")
                    # Query the server with glue records IP
                    # print the query sent
                    print(f"TRACE QUERY:({glueIP}, {name}, {qtype})")
                try:
                    reply = query(glueIP, name, qtype, timeout)
                except TimeoutError:
                    raise DNSError(f"{nameServer} does not exist")
            else:
                return reply.answers
        else:
            raise DNSError(f"DOMAIN NAME:{name} DOES NOT EXIST")
    return None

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
            if response.flags & 0xF == 3:
                print(f"{args.name} DOES NOT EXIST")
            elif ((response.flags & 0xF) == 0) and (len(response.answers) == 0):
                print(
                    f"{args.name} exists but has not record of the requested type {args.type}")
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
