#!/usr/bin/env python3
"""Signerless protected-USB M5 -> M6 bootstrap proof transport.

The operator supplies an independently accepted public fingerprint and old
record hash. An external holder of the existing association key signs the
printed canonical request. This tool never loads a private key.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import struct
import time

from improv_serial import Decoder, frame
from kv_test import open_serial, write_serial
from m6_bootstrap_installer import load_package, require

RPC = 0x84
BEGIN_BYTES = 195
PROOF_BYTES = 129


def packet(body: bytes) -> bytes:
    require(0 < len(body) <= 253, "Invalid bootstrap RPC size")
    return frame(3, bytes((RPC, len(body))) + body)


def begin_bytes(action: str, uid: str, fingerprint: str, old_record: str,
                normal: bytes, recovery: bytes, bootloader: bytes) -> bytes:
    require(re.fullmatch(r"keyvalet-[0-9a-f]{12}", uid) is not None,
            "Full hardware UID required")
    require(action in ("select", "adopt"), "Invalid bootstrap action")
    for value in (fingerprint, old_record):
        require(re.fullmatch(r"[0-9a-f]{64}", value) is not None,
                "Independently accepted fingerprint/old record SHA-256 required")
    body = (bytes((1, 1 if action == "select" else 2)) + uid.encode("ascii") +
            bytes.fromhex(fingerprint) + bytes.fromhex(old_record) +
            hashlib.sha256(normal).digest() + hashlib.sha256(recovery).digest() +
            hashlib.sha256(bootloader).digest() +
            struct.pack("<III", len(normal), len(recovery), len(bootloader)))
    require(len(body) == BEGIN_BYTES, "Bootstrap request length differs")
    return body


def proof_parameters(action: str, installation: str | None = None) -> bytes:
    if action == "select":
        return bytes(64)
    require(installation is not None and re.fullmatch(r"[0-9a-f]{64}", installation) is not None,
            "Accepted installation identity SHA-256 required for adoption")
    return bytes.fromhex(installation) + secrets.token_bytes(16) + secrets.token_bytes(16)


def canonical(begin: bytes, nonce: bytes, parameters: bytes) -> str:
    require(len(begin) == BEGIN_BYTES and len(nonce) == 32 and len(parameters) == 64,
            "Invalid canonical bootstrap fields")
    return f"KEYVALET-BOOTSTRAP-V1\n{begin.hex()}\n{nonce.hex()}\n{parameters.hex()}\n"


class UsbDevice:
    def __init__(self, fd, protocol_rpc=RPC):
        self.fd, self.decoder, self.protocol_rpc = fd, Decoder(), protocol_rpc

    def rpc(self, body: bytes) -> list[str]:
        require(0 < len(body) <= 253, "Invalid vendor RPC size")
        write_serial(self.fd, frame(3, bytes((self.protocol_rpc, len(body))) + body))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if not select.select([self.fd], [], [], 1)[0]:
                continue
            chunk = os.read(self.fd, 4096)
            if not chunk:
                raise RuntimeError("USB disconnected; result is uncertain; inspect after reboot")
            events, _ = self.decoder.feed(chunk)
            for event in events:
                if event["event"] == "error" and event["value"]:
                    raise RuntimeError("Bootstrap rejected; inspect device and restart with a fresh challenge")
                if event["event"] == "result" and event["command"] == self.protocol_rpc:
                    return event["values"]
        raise RuntimeError("USB timeout; result is uncertain; inspect after reboot")


def capture_recovery_health(package, port, uid):
    """Collect only live evidence over the explicit physical USB channel.

    No saved receipt or operator-supplied JSON is accepted by the installer.
    The same invocation then checks the evidence against ROM code/OTA reads.
    """
    nonce = secrets.token_bytes(16)
    image_hash = hashlib.sha256(package.image('recovery')).digest()
    request = b'\x04' + nonce + bytes.fromhex(package.sha256) + image_hash + \
        struct.pack('<I',len(package.image('recovery')))
    fd = open_serial(port)
    try:
        response = UsbDevice(fd).rpc(request)
    finally:
        os.close(fd)
    require(len(response)==1 and re.fullmatch(r'[0-9a-f]{250}',response[0]) is not None,
            'Missing bounded recovery-health response; older firmware cannot satisfy this gate')
    raw = bytes.fromhex(response[0])
    require(raw[:2]==b'\x01\x0f' and raw[2:23]==uid.encode('ascii') and
            raw[23:39]!=bytes(16) and raw[39:55]==nonce and
            raw[55:87]==bytes.fromhex(package.sha256) and raw[87:119]==image_hash and
            raw[123:125]==b'\x02\x02',
            'Recovery health UID, nonce, package, image, OTA or M5-import state differs')
    return {'uid':uid,'boot':raw[23:39].hex(),'observed':time.monotonic(),
            'package_sha256':package.sha256,'image_sha256':image_hash.hex(),
            'offset':struct.unpack_from('<I',raw,119)[0],'state':raw[123],
            'trust':raw[124],'flags':raw[1]}


def accepted_status(device: UsbDevice, uid: str, fingerprint: str,
                    old_record: str, action: str) -> list[str]:
    response = device.rpc(b"\x00")
    require(response == ["BOOTSTRAP-USB-V1", uid, fingerprint, old_record,
                         "RECOVERY_SELECT" if action == "select" else "NORMAL_ADOPT", "VALID"],
            "Device variant, physical UID, legacy authority, or OTA health differs")
    return response


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="explicit protected USB path")
    parser.add_argument("--expected-uid", required=True)
    parser.add_argument("--expected-fingerprint", required=True)
    parser.add_argument("--expected-old-record-sha256", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    status = sub.add_parser("status", help="read-only pre/post-adoption evidence")
    status.add_argument("--installation-sha256", help="accepted installation hash after adoption")
    begin = sub.add_parser("begin")
    begin.add_argument("--package", type=Path, required=True)
    begin.add_argument("--action", choices=("select", "adopt"), required=True)
    begin.add_argument("--installation-sha256", help="accepted installation ID hash for adopt")
    begin.add_argument("--request", type=Path, required=True, help="new public request JSON path")
    prove = sub.add_parser("prove")
    prove.add_argument("--request", type=Path, required=True)
    prove.add_argument("--signature", required=True, help="external P-256 raw r||s, lowercase 128 hex")
    args = parser.parse_args()
    try:
        if args.command == "begin":
            package = load_package(args.package)
            require(not args.request.exists(), "Request file exists")
            parameters = proof_parameters(args.action, args.installation_sha256)
            first = begin_bytes(args.action, args.expected_uid, args.expected_fingerprint,
                                args.expected_old_record_sha256, package.image("normal"),
                                package.image("recovery"),
                                package.content["bootloader-m6-rollback.bin"])
        elif args.command == "prove":
            request = json.loads(args.request.read_text())
            require(set(request) == {"action", "uid", "fingerprint", "old_record_sha256",
                                     "begin_hex", "nonce_hex", "parameters_hex", "canonical"},
                    "Malformed bootstrap request file")
            require(request["uid"] == args.expected_uid and
                    request["fingerprint"] == args.expected_fingerprint and
                    request["old_record_sha256"] == args.expected_old_record_sha256,
                    "Request identity differs from accepted inventory")
            require(re.fullmatch(r"[0-9a-f]{128}", args.signature) is not None,
                    "Raw P-256 signature must be 128 lowercase hex digits")
            first = bytes.fromhex(request["begin_hex"])
            nonce = bytes.fromhex(request["nonce_hex"])
            parameters = bytes.fromhex(request["parameters_hex"])
            require(canonical(first, nonce, parameters) == request["canonical"] and
                    first[1] == (1 if request["action"] == "select" else 2),
                    "Canonical request changed")
        fd = open_serial(args.port)
        try:
            device = UsbDevice(fd)
            if args.command == "status":
                response = device.rpc(b"\x00")
                if response and response[0] == "M6_LIFECYCLE_PRESENT":
                    require(args.installation_sha256 is not None and
                            response == ["M6_LIFECYCLE_PRESENT", args.expected_uid,
                                         args.expected_fingerprint, args.installation_sha256,
                                         "DISABLED_DURABLE"],
                            "Adopted lifecycle identity differs from accepted inventory")
                else:
                    require(response[:4] == ["BOOTSTRAP-USB-V1", args.expected_uid,
                                              args.expected_fingerprint,
                                              args.expected_old_record_sha256],
                            "Legacy bootstrap identity differs")
                print(" ".join(response))
                return 0
            accepted_status(device, args.expected_uid, args.expected_fingerprint,
                            args.expected_old_record_sha256,
                            args.action if args.command == "begin" else request["action"])
            if args.command == "begin":
                response = device.rpc(first)
                require(len(response) == 4 and response[0] == "CHALLENGE" and
                        re.fullmatch(r"[0-9a-f]{64}", response[1]) is not None and
                        response[2] == "60", "Invalid device challenge")
                nonce = bytes.fromhex(response[1])
                request = {"action": args.action, "uid": args.expected_uid,
                           "fingerprint": args.expected_fingerprint,
                           "old_record_sha256": args.expected_old_record_sha256,
                           "begin_hex": first.hex(), "nonce_hex": nonce.hex(),
                           "parameters_hex": parameters.hex(),
                           "canonical": canonical(first, nonce, parameters)}
                with args.request.open("x") as output:
                    json.dump(request, output, sort_keys=True, indent=2)
                    output.write("\n")
                print("CHALLENGE ARMED: perform the five-second physical release, sign canonical, prove within 60 seconds")
                print(request["canonical"], end="")
            else:
                result = device.rpc(b"\x02" + bytes.fromhex(args.signature) + parameters)
                require(result == (["TRIAL_SELECTED"] if request["action"] == "select" else
                                   ["APPLIED_REBOOT_REQUIRED"]),
                        "Uncertain bootstrap outcome; stop and inspect after reboot")
                print(result[0])
        finally:
            os.close(fd)
    except (ValueError, OSError, KeyError, TypeError, IndexError, RuntimeError) as exc:
        parser.exit(1, f"STOP: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
