# -*- coding: utf-8 -*-
"""A validator stand-in on a loopback socket, for tests that need the real HTTP transport.

It keeps the identity's ContinuID head, accepts every molecule once, keeps recovery receipts, and
misbehaves on request: ``fault[operation]`` is called with the fake and the request and returns what
to put on the wire instead of the normal answer (None = answer normally).
"""

import json
import re
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from knishioclient.client.KnishIOClient import KnishIOClient
from knishioclient.libraries import crypto
from knishioclient.models import Wallet

TOKEN = "TOK"

DROP = object()       # close the connection without a reply
TRUNCATE = object()   # promise a whole reply, send half of it


def row(bundle, position, address, token, amount="0"):
    return {"address": address, "bundleHash": bundle, "tokenSlug": token, "batchId": None, "position": position,
            "characters": "BASE64", "pubkey": None, "amount": amount, "createdAt": None, "tokenUnits": []}


def always(status, body, **headers):
    return lambda fake, request: (status, body, headers)


class PlaintextTestCase(unittest.TestCase):
    """For tests without encrypted sessions: wallets get a placeholder ML-KEM key pair, because
    deriving a real one without libkcore starts a Node process for every wallet."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.enterClassContext(mock.patch.object(
            crypto, "keypair_from_seed", lambda seed, param_set: (bytes(Wallet.PUBKEY_BYTES[param_set]), b"")))


class FakeValidator:
    def __init__(self, balance="1000", genesis=False, recovery=True, status_query=True):
        # A new identity each time: the SDK remembers for the life of the process where one has signed
        self.secret = crypto.generate_secret()
        self.bundle = crypto.generate_bundle_hash(self.secret)
        self.head_position, self.token_position = Wallet.generate_position(), Wallet.generate_position()
        self.head = None if genesis else row(
            self.bundle, self.head_position,
            Wallet(secret=self.secret, token="USER", position=self.head_position, ots_version=2).address, "USER")
        self.balance = balance
        self.recovery, self.status_query = recovery, status_query
        self.fault, self.delay = {}, {}
        self.expires_at = 9999999999
        self.sessions = None  # token -> cell; None = every token is "session-token" and never checked
        self.requests = []    # [operation, inner request, X-Auth-Token, was it encrypted]
        self.statuses, self.digests = {}, {}
        self.node = None      # the validator's ML-KEM wallet, once a session is encrypted
        self.client_pubkey = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                reply = fake.answer(request, self.headers.get("X-Auth-Token"))
                if reply is DROP:
                    self.close_connection = True
                    self.connection.shutdown(2)
                    return
                truncate = reply[0] is TRUNCATE
                status, body, headers = (200, reply[1], {}) if truncate else reply
                raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    for name, value in headers.items():
                        self.send_header(name, value)
                    self.end_headers()
                    self.wfile.write(raw[:len(raw) // 2] if truncate else raw)
                    if truncate:
                        self.close_connection = True
                except OSError:
                    pass  # the client hung up first

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = "http://127.0.0.1:%d/graphql" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def client(self) -> KnishIOClient:
        client = KnishIOClient(self.url)
        client.set_cell_slug("public")
        client.set_secret(self.secret)
        return client

    def seen(self, operation) -> list:
        return [request for name, request, _, _ in self.requests if name == operation]

    def proposals(self) -> list:
        return [request["variables"]["molecule"] for request in self.seen("ProposeMolecule")]

    def answer(self, request, token, encrypted=False):
        operation = re.search(r"\{\s*(\w+)", request["query"]).group(1)
        if operation == "CipherHash":
            inner = self.node.decrypt_my_message_ml(json.loads(request["variables"]["Hash"]))
            reply = self.answer(inner, token, True)
            if reply is DROP or reply[0] is TRUNCATE:
                return reply
            sealed = self.node.encrypt_string_ml(reply[1], self.client_pubkey)
            return reply[0], {"data": {"CipherHash": {"hash": sealed}}}, reply[2]
        self.requests.append([operation, request, token, encrypted])
        time.sleep(self.delay.get(operation, 0))
        molecule = (request["variables"] or {}).get("molecule")
        if self.sessions is not None and molecule and molecule["atoms"][0]["isotope"] != "U" \
                and self.sessions.get(token, DROP) != molecule["cellSlug"]:
            return 401, {"errors": [{"message": "no session for this cell"}]}, {}
        fault = self.fault.get(operation)
        if fault is not None:
            reply = fault(self, request)
            if reply is not None:
                return reply
        return 200, getattr(self, "on_" + operation)(request["variables"] or {}, request), {}

    def on_ContinuId(self, variables, request):
        return {"data": {"ContinuId": self.head}}

    def on_Balance(self, variables, request):
        own = Wallet(secret=self.secret, token=TOKEN, position=self.token_position, ots_version=2)
        return {"data": {"Balance": row(self.bundle, self.token_position, own.address, TOKEN, self.balance)
                         if variables.get("bundleHash") == self.bundle else None}}

    def on_AccessToken(self, variables, request):
        return {"data": {"AccessToken": {"token": "guest-token", "pubkey": None, "expiresAt": 9999999999}}}

    def on_ProposeMolecule(self, variables, request, status="accepted", reason=None):
        molecule = variables["molecule"]
        molecular_hash, atoms = molecule["molecularHash"], molecule["atoms"]
        if molecular_hash in self.statuses:
            return self.verdict(molecular_hash, "rejected", "Molecule with this hash already exists: x")
        self.statuses[molecular_hash] = status
        self.digests[molecular_hash] = (request.get("extensions") or {}).get("knishioRecovery")
        if status == "accepted":
            self.apply(atoms)
        payload = None
        if atoms[0]["isotope"] == "U":
            metas = {item["key"]: item["value"] for item in atoms[0]["meta"]}
            key = None
            if metas["encrypt"] == "true":
                self.node = Wallet(secret="fedcba9876543210" * 8, token="AUTH", position="cd" * 32)
                self.client_pubkey, key = metas["walletPubkey"], self.node.pubkey
            payload = json.dumps({"token": self.issue(molecule), "key": key, "expiresAt": self.expires_at})
        return self.verdict(molecular_hash, status, reason, payload)

    def issue(self, molecule):
        if self.sessions is None:
            return "session-token"
        token = "session-token-%d" % len(self.requests)
        self.sessions[token] = molecule["cellSlug"]
        return token

    def apply(self, atoms):
        for atom in atoms:
            if atom["isotope"] == "I":
                self.head = row(self.bundle, atom["position"], atom["walletAddress"], "USER")

    @staticmethod
    def verdict(molecular_hash, status, reason=None, payload=None):
        return {"data": {"ProposeMolecule": {
            "molecularHash": molecular_hash, "status": status, "reason": reason, "payload": payload}}}

    def on_RecoverMolecule(self, variables, request):
        if not self.recovery:
            return {"data": None, "errors": [{"message": 'Unknown field "RecoverMolecule" on type "Mutation"'}]}
        molecular_hash = variables["molecularHash"]
        digest = crypto.shake256("knishio-recovery:v1:%s:%s" % (molecular_hash, variables["recoverySecret"]), 256)
        known = self.digests.get(molecular_hash) == digest
        return {"data": {"RecoverMolecule": self.status_of(molecular_hash) if known else None}}

    def on_moleculeStatus(self, variables, request):
        if not self.status_query:
            return {"data": None, "errors": [{"message": 'Unknown field "moleculeStatus" on type "Query"'}]}
        return {"data": {"moleculeStatus": self.status_of(variables["hash"])}}

    def status_of(self, molecular_hash):
        status = self.statuses.get(molecular_hash)
        return status and {"molecularHash": molecular_hash, "status": status, "reason": None}


def commit_then_drop(fake, request):
    fake.on_ProposeMolecule(request["variables"], request)
    return DROP


def store_pending_then_drop(fake, request):
    fake.on_ProposeMolecule(request["variables"], request, status="pending")
    return DROP
