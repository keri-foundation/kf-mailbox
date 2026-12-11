# -*- encoding: utf-8 -*-
"""Smoke the hosted mailbox deposit path used by Locksmith IPEX forwarding."""
import base64
import contextlib
import io
import json
import logging
import pathlib
import sys
import types

import falcon
import pytest
from falcon import testing
from keri import help as keri_help
from keri import kering
from keri.app import forwarding, habbing, httping
from keri.app.forwarding import StreamPoster
from keri.app.httping import CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE
from keri.core import coring, eventing, parsing, signing
from keri.core.counting import Codens, Counter
from keri.core.eventing import exchange, messagize, query
from keri.core.serdering import SerderKERI
from keri.kering import Kinds, Roles, Schemes, Vrsn_1_0, Vrsn_2_0
from keri.peer import exchanging

from kfmailbox import cli, mailboxing
from kfmailbox.mailboxing import MailboxService

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def test_two_controllers_exchange_through_registered_mailbox():
    service = MailboxService(temp=True, host="127.0.0.1", port=6732)
    try:
        with habbing.openHab(name="sender", temp=True, version=Vrsn_2_0) as (hby, sender), \
                habbing.openHab(name="receiver", temp=True, version=Vrsn_2_0) as (_, receiver), \
                habbing.openHab(name="outsider", temp=True, version=Vrsn_2_0) as (_, outsider):
            boot = testing.TestClient(service.bootApp)
            created = boot.simulate_post("/mailboxes", json={"aid": receiver.pre})
            assert created.status_code == 200
            body = created.json
            assert body["cid"] == receiver.pre
            assert body["eid"] == service.hab.pre
            assert body["oobis"] == [f"http://127.0.0.1:6732/oobi/{service.hab.pre}/controller"]

            again = boot.simulate_post("/mailboxes", json={"aid": receiver.pre})
            assert again.json["eid"] == service.hab.pre

            public = testing.TestClient(service.publicApp)
            origin = {"Origin": "https://wallet.keri.foundation"}
            oobi = public.simulate_get(f"/oobi/{service.hab.pre}/controller", headers=origin)
            assert oobi.status_code == 200
            assert oobi.headers["content-type"] == "application/cesr"
            assert service.hab.pre.encode() in oobi.content or len(oobi.content) > 0

            assert oobi.headers["access-control-allow-origin"] == "*"
            assert {"keri-aid", "cesr-attachment"} <= set(oobi.headers["access-control-expose-headers"].split(", "))
            assert oobi.headers["keri-aid"] == service.hab.pre

            path = f"/oobi/{receiver.pre}/mailbox/{service.hab.pre}"
            assert public.simulate_get(path).status_code == 404
            service.parser.parse(ims=bytearray(receiver.replay(gvrsn=Vrsn_2_0)), local=False)
            assert public.simulate_get(path).status_code == 404
            service.parser.parse(ims=receiver.makeEndRole(
                eid=service.hab.pre, role=Roles.mailbox, version=Vrsn_2_0), local=False)
            introduction = public.simulate_get(path)
            assert introduction.status_code == 200
            assert introduction.headers["vary"] == "Origin"
            assert introduction.headers["content-type"] == "application/cesr"
            hby.psr.parse(ims=bytearray(introduction.content), local=False)
            assert sender.endsFor(receiver.pre)[Roles.mailbox][service.hab.pre][Schemes.http] == service.url
            service.hby.kevers.pop(receiver.pre)
            assert service.hby.db.states.get((receiver.pre,)) is not None
            assert public.simulate_get(path).status_code == 200

            exn = exchange(
                sender=sender.pre,
                receiver=receiver.pre,
                route="/echo",
                attributes={"note": "demo"},
                version=Vrsn_2_0,
                pvrsn=Vrsn_2_0,
                gvrsn=Vrsn_2_0,
                kind=Kinds.json,
            )
            poster = StreamPoster(hby=hby, hab=sender, recp=receiver.pre, topic="credential", version=Vrsn_2_0)
            framed = messagize(exn, sigers=sender.sign(ser=exn.raw), framed=True, gvrsn=Vrsn_2_0)
            poster.send(serder=exn, attachment=bytes(framed[exn.size:]))
            messengers = poster.deliver()
            request = list(messengers[0].client.requests)[0]
            assert request["method"] == "PUT"

            headers = {key: str(value) for key, value in request["headers"].items()}
            environ = testing.create_environ(
                path="/", method="PUT", body=bytes(request["body"]), headers=headers | origin,
            )
            deposited = testing.StartResponseMock()
            assert b"".join(service.publicApp(environ, deposited)) == b""
            assert deposited.status == falcon.HTTP_204
            assert deposited.headers_dict["access-control-allow-origin"] == "*"
            service.parser.parse(local=False)

            rows = list(service.mbx.cloneTopicIter(topic=f"{receiver.pre}/credential"))
            assert len(rows) == 1

            qry = query(
                pre=receiver.pre, route="mbx", query={"i": receiver.pre, "topics": {"/credential": 0}},
                version=Vrsn_2_0, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json,
            )
            signed = receiver.endorse(qry)
            environ = testing.create_environ(
                path="/", method="POST", body=bytes(qry.raw),
                headers={
                    **origin,
                    "Content-Type": CESR_CONTENT_TYPE,
                    "Accept": "text/event-stream",
                    CESR_ATTACHMENT_HEADER: bytes(signed[qry.size:]).decode(),
                },
            )
            # Capture initial headers without draining the open SSE stream.
            start_response = testing.StartResponseMock()
            service.publicApp(environ, start_response)
            assert start_response.status == falcon.HTTP_200
            assert start_response.headers_dict["content-type"] == "text/event-stream"
            assert start_response.headers_dict["access-control-allow-origin"] == "*"
            assert start_response.headers_dict["x-accel-buffering"] == "no"

            outsiderExn = exchange(
                sender=sender.pre,
                receiver=outsider.pre,
                route="/echo",
                attributes={"note": "no"},
                version=Vrsn_2_0,
                pvrsn=Vrsn_2_0,
                gvrsn=Vrsn_2_0,
                kind=Kinds.json,
            )
            hby.psr.parse(ims=bytearray(outsider.replay(gvrsn=Vrsn_2_0)), local=False)
            hby.psr.parse(ims=outsider.makeEndRole(
                eid=service.hab.pre, role=Roles.mailbox, version=Vrsn_2_0), local=False)
            poster = StreamPoster(hby=hby, hab=sender, recp=outsider.pre, topic="credential", version=Vrsn_2_0)
            outsiderFramed = messagize(
                outsiderExn,
                sigers=sender.sign(ser=outsiderExn.raw),
                framed=True,
                gvrsn=Vrsn_2_0,
            )
            poster.send(serder=outsiderExn, attachment=bytes(outsiderFramed[outsiderExn.size:]))
            request = list(poster.deliver()[0].client.requests)[0]
            req = falcon.Request(testing.create_environ(
                method="PUT",
                body=bytes(request["body"]),
                headers={key: str(value) for key, value in request["headers"].items()},
            ))
            service.httpEnd.on_put(req, falcon.Response())
            service.parser.parse(local=False)
            assert not list(service.mbx.cloneTopicIter(topic=f"{outsider.pre}/credential"))

            missing = boot.simulate_delete(f"/mailboxes/{outsider.pre}")
            assert missing.status_code == 404
            removed = boot.simulate_delete(f"/mailboxes/{receiver.pre}")
            assert removed.status_code == 204
            assert not service.registrar.allowed(receiver.pre)
            assert public.simulate_get(path).status_code == 404
    finally:
        service.close(clear=True)


def test_recipient_oobi_requires_registered_signed_mailbox_authorization():
    service = MailboxService(temp=True)
    try:
        with habbing.openHab(name="recipient", temp=True, version=Vrsn_2_0) as (_, recipient), \
                habbing.openHab(name="other", temp=True, version=Vrsn_2_0) as (_, other):
            public = testing.TestClient(service.publicApp)
            path = f"/oobi/{recipient.pre}/mailbox/{service.hab.pre}"
            service.parser.parse(ims=bytearray(recipient.replay(gvrsn=Vrsn_2_0)), local=False)
            authorization = recipient.makeEndRole(
                eid=service.hab.pre, role=Roles.mailbox, version=Vrsn_2_0)
            reply = SerderKERI(raw=authorization)
            forged = messagize(reply, sigers=other.sign(ser=reply.raw), gvrsn=Vrsn_2_0)
            service.registrar.allow(recipient.pre)
            service.parser.parse(ims=bytearray(forged), local=False)
            assert public.simulate_get(path).status_code == 404
            service.registrar.drop(recipient.pre)
            service.parser.parse(ims=bytearray(authorization), local=False)
            assert public.simulate_get(path).status_code == 404
            service.registrar.allow(recipient.pre)
            assert public.simulate_get(path).status_code == 200
            assert public.simulate_get(f"/oobi/{recipient.pre}").status_code == 200
            assert public.simulate_get(f"/oobi/{recipient.pre}/mailbox/{other.pre}").status_code == 404
            assert public.simulate_get(f"/oobi/{recipient.pre}/controller").status_code == 404
            service.parser.parse(ims=recipient.makeEndRole(
                eid=service.hab.pre, role=Roles.mailbox, allow=False, version=Vrsn_2_0), local=False)
            assert public.simulate_get(path).status_code == 404
    finally:
        service.close(clear=True)


def test_recipient_oobi_waits_for_witness_receipts():
    service = MailboxService(temp=True)
    try:
        with habbing.openHab(name="witness", temp=True, transferable=False,
                             version=Vrsn_2_0) as (hby, witness):
            recipient = hby.makeHab(name="witnessed-recipient", wits=[witness.pre],
                                    toad=1, version=Vrsn_2_0)
            service.registrar.allow(recipient.pre)
            service.parser.parse(ims=bytearray(recipient.replay(gvrsn=Vrsn_2_0)), local=False)
            authorization = recipient.makeEndRole(
                eid=service.hab.pre, role=Roles.mailbox, version=Vrsn_2_0)
            service.parser.parse(ims=bytearray(authorization), local=False)
            public = testing.TestClient(service.publicApp)
            path = f"/oobi/{recipient.pre}/mailbox/{service.hab.pre}"
            assert public.simulate_get(path).status_code == 404
            service.parser.parse(ims=witness.witness(recipient.kever.serder), local=False)
            service.kvy.processEscrows()
            service.parser.parse(ims=bytearray(authorization), local=False)
            assert public.simulate_get(path).status_code == 200
    finally:
        service.close(clear=True)


def test_boot_health_and_invalid_aid():
    service = MailboxService(temp=True)
    try:
        boot = testing.TestClient(service.bootApp)
        assert boot.simulate_get("/health").status_code == 204
        rejected = boot.simulate_post("/mailboxes", json={"aid": "not-an-aid"})
        assert rejected.status_code == 400
    finally:
        service.close(clear=True)


def test_public_app_cors_allowlist_and_boot_isolation():
    origin = "https://wallet.keri.foundation"
    service = MailboxService(temp=True, corsAllowOrigins=f"HTTP://LOCALHOST:4173, {origin}:443, http://127.0.0.1:4173")
    try:
        public = testing.TestClient(service.publicApp)
        requested = "content-type, cesr-attachment, cesr-destination"
        headers = {
            "Origin": origin,
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": requested,
        }
        for wallet_origin in ("http://localhost:4173", origin, "http://127.0.0.1:4173"):
            preflight = public.simulate_options("/", headers=headers | {"Origin": wallet_origin})
            assert preflight.status_code == 200
            assert preflight.headers["access-control-allow-origin"] == wallet_origin
            assert {"PUT", "POST"} <= set(preflight.headers["access-control-allow-methods"].split(", "))
            assert preflight.headers["access-control-allow-headers"] == requested
            assert "access-control-allow-credentials" not in preflight.headers

        for wallet_origin, allowed in ((origin, origin), ("https://other.example", None)):
            missing = public.simulate_get("/missing", headers={"Origin": wallet_origin})
            assert missing.status_code == 404
            assert "origin" in missing.headers["vary"].lower().split(", ")
            assert missing.headers.get("access-control-allow-origin") == allowed

        headers["Access-Control-Request-Method"] = "POST"
        internal = testing.TestClient(service.bootApp).simulate_options("/mailboxes", headers=headers)
        assert "access-control-allow-origin" not in internal.headers
    finally:
        service.close(clear=True)


@pytest.mark.parametrize("origins", [
    "", "*,https://wallet.example", "https://wallet.example/path", "file://wallet.example",
    "null", "https://wallet.example:99999",
    "http://127.1:4173", "http://4294967296", "http://0x100000000", "http://127.16777216",
])
def test_mailbox_rejects_invalid_origins(origins):
    with pytest.raises(ValueError):
        MailboxService(temp=True, corsAllowOrigins=origins)


# --- kf-mailbox#3: keripy Poster.forward /fwd envelopes -----------------------------------------
#
# keripy Poster.forward (bd5a0bb..84ef932; witness-hk's Respondant uses it to answer a holder's
# queries) sends a v1 /fwd exn endorsed with v2-genus attachments, but counts the embedded payload
# with the v1 PathedMaterialCouples code -L. Under the v2 genus -L is WitnessIdxSigs, so extraction
# failed, the deposit was still answered 204, and nothing was stored.


class Capture:
    """Stands in for agenting.HTTPMessenger: Poster.forward appends one envelope to msgs."""

    idle = True

    def __init__(self):
        self.msgs = []


class ClientStub:
    """hio http Client stand-in for keripy httping.streamCESRRequests."""

    requester = types.SimpleNamespace(path="/")

    def __init__(self):
        self.requests = []

    def request(self, method, path, headers, body):
        self.requests.append(dict(method=method, path=path, headers=headers, body=body))


class LogRecords(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def messages(self, level=logging.DEBUG):
        return [record.getMessage() for record in self.records if record.levelno >= level]


@pytest.fixture
def keri_log():
    """Capture the shared hio/keripy logger (kfmailbox logs through the same singleton)."""
    logger = mailboxing.logger
    level = logger.level
    handler = LogRecords()
    logger.addHandler(handler)

    def at(lvl):
        logger.setLevel(lvl)
        return handler

    yield at
    logger.removeHandler(handler)
    logger.setLevel(level)


def deposit(service, body, method="PUT", headers=None):
    """Send one request through the public WSGI app (CORS middleware and keripy HttpEnd)."""
    headers = headers if headers is not None else {
        "Content-Type": "application/cesr", "CESR-DESTINATION": service.hab.pre}
    # create_environ, not simulate_put: falcon's validator rejects HttpEnd's Content-Type on a 204.
    environ = testing.create_environ(path="/", method=method, body=bytes(body), headers=headers)
    started = testing.StartResponseMock()
    assert b"".join(service.publicApp(environ, started)) == b""
    assert started.status == falcon.HTTP_204


def drain(service):
    """What MailboxStart.msgDo and escrowDo do on each pass."""
    service.parser.parse(local=False)
    service.kvy.processEscrows()
    service.exc.processEscrow()


def stored(service, recp, topic="replay"):
    return [bytes(row[-1]) for row in service.mbx.cloneTopicIter(topic=f"{recp}/{topic}")]


def openWorld(stack, monkeypatch, witnessKind=Kinds.cesr, issuerKind=Kinds.json):
    """A mailbox, a witness wired as witness-hk wires it, a holder, and an issuer with icp/rot/ixn."""
    service = MailboxService(temp=True)
    stack.callback(service.close, clear=True)
    hby = stack.enter_context(habbing.openHby(name="witness", temp=True, version=Vrsn_2_0))
    _, holder = stack.enter_context(habbing.openHab(name="holder", temp=True, version=Vrsn_2_0))
    _, issuer = stack.enter_context(habbing.openHab(name="issuer", temp=True, version=Vrsn_2_0,
                                                    kind=issuerKind))
    # witness-hk: Habery(version=Vrsn_2_0), makeHab(transferable=False, kind=cesr)
    witness = hby.makeHab(name="witness", transferable=False, version=Vrsn_2_0, kind=witnessKind)
    issuer.rotate(kind=issuerKind, version=Vrsn_2_0)
    issuer.interact(data=[], kind=issuerKind, version=Vrsn_2_0)
    hby.psr.parse(ims=bytearray(issuer.replay(gvrsn=Vrsn_2_0)), local=False)

    sent = []
    monkeypatch.setattr(forwarding, "messengerFrom",
                        lambda hab, pre, urls: sent.append(Capture()) or sent[-1])
    poster = forwarding.Poster(hby=hby)  # Respondant's Poster: version defaults to hby.version (v2)
    poster.extend = lambda doers: None
    ends = {service.hab.pre: {Schemes.http: service.url}}

    def forward(payload, recp=None, topic="replay", hab=None):
        """keripy Poster.forward as Respondant.cueDo drives it; returns the queued envelope."""
        raw = bytearray(payload)
        serder = SerderKERI(raw=raw)
        del raw[:serder.size]
        for _ in poster.forward(hab or witness, ends, recp=recp or holder.pre, serder=serder,
                                atc=raw, topic=topic):
            pass
        return bytes(sent.pop().msgs[0])

    # Kevery's answer to a `logs` query (keri/core/eventing.py processQuery)
    replays = [bytes(msg) for msg in hby.db.clonePreIter(pre=issuer.pre, fn=0, version=Vrsn_2_0)]
    return types.SimpleNamespace(service=service, hby=hby, holder=holder, issuer=issuer,
                                 witness=witness, ends=ends, forward=forward, replays=replays)


@pytest.fixture
def world(monkeypatch):
    with contextlib.ExitStack() as stack:
        yield openWorld(stack, monkeypatch)


def streamPosterBodies(w, payload, topic="replay"):
    """The same payload as a native v2 /fwd from keripy StreamPoster (Locksmith's path)."""
    with habbing.openHby(name="streamer", temp=True, version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="streamer", transferable=False, version=Vrsn_2_0, kind=Kinds.cesr)
        hab.endsFor = lambda recp: {Roles.mailbox: w.ends}
        poster = StreamPoster(hby=hby, hab=hab, recp=w.holder.pre, topic=topic, version=Vrsn_2_0)
        serder = SerderKERI(raw=bytearray(payload))
        poster.send(serder=serder, attachment=bytes(payload[serder.size:]), gvrsn=Vrsn_2_0)
        return [bytes(request["body"]) for messenger in poster.deliver()
                for request in messenger.client.requests]


def mixedEnvelope(hab, route, payload, recp, topic="replay"):
    """Poster.forward's shape (v1 body, v2-genus endorsement, v1 -L embed counter) on any route."""
    exn, atc = exchanging.specialExchange(sender=hab.pre, route=route,
                                          modifiers=dict(pre=recp, topic=topic), attributes={},
                                          embeds=dict(evt=bytearray(payload)), version=Vrsn_1_0)
    return bytearray(hab.endorse(serder=exn, last=False, framed=True, gvrsn=Vrsn_2_0)) + atc


# Positive


def test_witness_replay_from_v1_poster_forward_is_stored(world):
    """witness-hk answers a holder's `logs` query through keripy Respondant -> Poster.forward."""
    w = world
    w.service.registrar.allow(w.holder.pre)
    for payload in w.replays:  # Respondant.cueDo "replay" cue, topic="replay"
        # A kind=cesr witness leads with a native CESR message, so keripy 84ef932
        # HTTPMessenger.msgDo PUTs the whole envelope as one application/cesr body.
        deposit(w.service, w.forward(payload))
        drain(w.service)
    assert stored(w.service, w.holder.pre) == w.replays


@pytest.mark.parametrize("witnessKind", ["cesr", "json"])
def test_recorded_keripy_84ef932_poster_forward_is_stored(witnessKind):
    """Wire bytes recorded from keripy 84ef932 (witness-hk 126aafa's pin).

    See tests/fixtures/make_poster_forward_84ef932.py. The cesr witness is how witness-hk
    deploys (one PUT per envelope); the json witness is the issue's report (POSTs).
    """
    fixture = json.loads((FIXTURES / "poster_forward_84ef932.json").read_text())
    assert fixture["keripy"] == "84ef932faa9c9609aa9576256f6bb64982fbaaba"
    witness = fixture["witnesses"][witnessKind]
    payloads = [base64.b64decode(payload) for payload in fixture["payloads"]]
    payloads = payloads[-len(witness["envelopes"]):]
    service = MailboxService(temp=True)
    try:
        service.registrar.allow(fixture["holder"])
        for envelope in witness["envelopes"]:
            for request in envelope:
                deposit(service, base64.b64decode(request["body"]), method=request["method"],
                        headers=request["headers"])
            drain(service)
        assert stored(service, fixture["holder"], fixture["topic"]) == payloads
    finally:
        service.close(clear=True)


def test_json_witness_poster_forward_over_post_is_stored(monkeypatch):
    """A kind=json witness: HTTPMessenger splits the envelope into one POST per message."""
    with contextlib.ExitStack() as stack:
        w = openWorld(stack, monkeypatch, witnessKind=Kinds.json)
        w.service.registrar.allow(w.holder.pre)
        for payload in w.replays:
            client = ClientStub()
            assert httping.streamCESRRequests(client=client, ims=bytearray(w.forward(payload)),
                                              dest=w.service.hab.pre) == len(client.requests) > 1
            for request in client.requests:
                headers = {key: value.decode() if isinstance(value, (bytes, bytearray)) else str(value)
                           for key, value in request["headers"].items() if key != "Content-Length"}
                deposit(w.service, request["body"], method="POST", headers=headers)
            drain(w.service)
        assert stored(w.service, w.holder.pre) == w.replays


def test_respondant_topics_receipt_and_reply_are_stored(world):
    """The other two Respondant cues: a witness receipt and a signed reply."""
    w = world
    w.service.registrar.allow(w.holder.pre)
    event = w.issuer.kever.serder
    receipt = bytes(w.witness.receipt(event, framed=True, version=event.pvrsn, kind=event.kind,
                                      gvrsn=event.pvrsn))
    rpy = eventing.reply(pre=w.witness.pre, route=f"/ksn/{w.witness.pre}",
                         data=w.hby.kevers[w.issuer.pre].state()._asdict(),
                         version=Vrsn_2_0, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)
    reply = bytes(w.witness.endorse(rpy, framed=False, gvrsn=rpy.pvrsn))
    for topic, payload in (("receipt", receipt), ("reply", reply)):
        deposit(w.service, w.forward(payload, topic=topic))
        drain(w.service)
        assert stored(w.service, w.holder.pre, topic) == [payload]


def test_cesr_native_issuer_payload_is_stored(monkeypatch):
    with contextlib.ExitStack() as stack:
        w = openWorld(stack, monkeypatch, issuerKind=Kinds.cesr)
        assert len(w.replays) == 3 and all(payload.startswith(b"-F") for payload in w.replays)
        w.service.registrar.allow(w.holder.pre)
        for payload in w.replays:
            deposit(w.service, w.forward(payload))
            drain(w.service)
        assert stored(w.service, w.holder.pre) == w.replays


def test_v1_genus_payload_attachments_are_stored(world):
    """A v1 KEL replayed in the v1 genus: its attachments parse only as v1."""
    w = world
    w.service.registrar.allow(w.holder.pre)
    with habbing.openHab(name="v1issuer", temp=True, version=Vrsn_1_0) as (hby, issuer):
        issuer.rotate(version=Vrsn_1_0)
        payloads = [bytes(msg) for msg in hby.db.clonePreIter(pre=issuer.pre, fn=0, version=Vrsn_1_0)]
    assert len(payloads) == 2 and all(payload.startswith(b'{"v":"KERI10') for payload in payloads)
    with pytest.raises(Exception):  # keripy raises TypeError here, not ExtractionError
        parsing.Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(payloads[0]), framed=True,
                                                      processive=False)
    for payload in payloads:
        deposit(w.service, w.forward(payload))
        drain(w.service)
    assert stored(w.service, w.holder.pre) == payloads


def bigPayload(payload, sigs=200):
    """payload with its attachment group grown past 4095 quadlets by many witness signatures."""
    size = SerderKERI(raw=bytearray(payload)).size
    outer = Counter(qb64b=payload[size:], version=Vrsn_2_0)
    assert outer.name == "AttachmentGroup"
    signer = signing.Salter(raw=b"0123456789abcdef").signer(transferable=False, temp=True)
    wigs = signing.Siger(raw=signer.sign(b"pad").raw, index=0).qb64b * sigs
    body = (payload[size + outer.byteSize():]
            + Counter(Codens.BigWitnessIdxSigs, count=len(wigs) // 4, version=Vrsn_2_0).qb64b + wigs)
    big = (payload[:size] + Counter(Codens.BigAttachmentGroup, count=len(body) // 4,
                                    version=Vrsn_2_0).qb64b + body)
    ims = bytearray(big)
    exts = parsing.Parser(version=Vrsn_2_0).parseOneBare(ims=ims, framed=True, processive=False)
    assert not ims and len(exts.wigers) == sigs
    return big


def test_big_pathed_counter(world):
    """Past 4095 quadlets specialExchange switches to --L, v2's BigWitnessIdxSigs."""
    w = world
    big = bigPayload(w.replays[0])
    exn, atc = exchanging.specialExchange(sender=w.witness.pre, route="/fwd",
                                          modifiers=dict(pre=w.holder.pre, topic="replay"),
                                          attributes={}, embeds=dict(evt=bytearray(big)),
                                          version=Vrsn_1_0)
    assert atc.startswith(b"--L")
    ims = bytearray(w.witness.endorse(serder=exn, last=False, framed=True, gvrsn=Vrsn_2_0)) + atc
    exts = mailboxing.MailboxParser(version=Vrsn_2_0).parseOneBare(ims=ims, framed=True,
                                                                   processive=False)
    assert len(exts.ptds) == 1 and len(exts.cigars) == 1 and not exts.wigers

    w.service.registrar.allow(w.holder.pre)
    deposit(w.service, w.forward(big))
    drain(w.service)
    assert stored(w.service, w.holder.pre) == [big]


def test_poster_forward_does_not_flush_stream_poster_deposit(world):
    """Both deposits share parser.ims; a failed extraction used to flush the good one too.

    This passes because the Poster.forward deposit now parses. Parsator still runs
    `del ims[:]` on any extraction error, so the flush itself is not fixed here.
    """
    w = world
    w.service.registrar.allow(w.holder.pre)
    deposit(w.service, w.forward(w.replays[0]))
    for body in streamPosterBodies(w, w.replays[1]):
        deposit(w.service, body)
    drain(w.service)
    rows = stored(w.service, w.holder.pre)
    assert len(rows) == 2 and rows[0] == w.replays[0]
    # StreamPoster rows are stored in v2 nested form, so compare the event SAID.
    nested = parsing.Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(rows[1]), framed=True,
                                                         processive=False)
    assert nested.serder.said == SerderKERI(raw=bytearray(w.replays[1])).said


# Regression (v2 / StreamPoster)


def test_stream_poster_v2_fwd_unchanged(world, keri_log):
    w = world
    records = keri_log(logging.INFO)
    w.service.registrar.allow(w.holder.pre)
    for payload in w.replays:
        for body in streamPosterBodies(w, payload):
            deposit(w.service, body)
        drain(w.service)
    rows = stored(w.service, w.holder.pre)
    assert [parsing.Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(row), framed=True,
                                                          processive=False).serder.said
            for row in rows] == [SerderKERI(raw=bytearray(payload)).said for payload in w.replays]
    assert not [m for m in records.messages() if "legacy Poster.forward" in m]


def test_v2_witness_sigs_on_v1_bodies_unchanged():
    """-L stays WitnessIdxSigs for every v1 body except a v1 exn on /fwd."""
    with habbing.openHab(name="ctl", temp=True, version=Vrsn_2_0) as (_, hab):
        signer = signing.Salter(raw=b"0123456789abcdef").signer(transferable=False, temp=True)
        other, _ = exchanging.specialExchange(sender=hab.pre, route="/other", modifiers={},
                                              attributes={}, embeds={}, version=Vrsn_1_0)
        fwd, _ = exchanging.specialExchange(sender=hab.pre, route="/fwd",
                                            modifiers=dict(pre=hab.pre, topic="x"), attributes={},
                                            embeds={}, version=Vrsn_1_0)
        siger = signing.Siger(raw=signer.sign(other.raw).raw, index=0)
        atc = Counter(Codens.WitnessIdxSigs, count=len(siger.qb64b) // 4,
                      version=Vrsn_2_0).qb64b + siger.qb64b
        parser = mailboxing.MailboxParser(version=Vrsn_2_0)
        exts = parser.parseOneBare(ims=bytearray(other.raw + atc), framed=True, processive=False)
        assert other.ked["v"].startswith("KERI10") and len(exts.wigers) == 1 and not exts.ptds
        exts = parser.parseOneBare(ims=bytearray(fwd.raw + atc), framed=True, processive=False)
        assert not exts.wigers and len(exts.ptds) == 1


def test_shim_scope_and_upstream_pin(world):
    w = world
    notFwd = mixedEnvelope(w.witness, "/not-fwd", w.replays[0], w.holder.pre)
    with pytest.raises(kering.ExtractionError):
        mailboxing.MailboxParser(version=Vrsn_2_0).parseOneBare(ims=notFwd, framed=True,
                                                                processive=False)
    # Stock keripy still fails on Poster.forward's envelope. When this starts passing,
    # keripy has fixed the mixed genus and MailboxParser can be reconsidered.
    fwd = mixedEnvelope(w.witness, "/fwd", w.replays[0], w.holder.pre)
    with pytest.raises(kering.ExtractionError):
        parsing.Parser(version=Vrsn_2_0).parseOneBare(ims=fwd, framed=True, processive=False)


def test_keripy_dispatch_table_guard():
    """MailboxParser overrides keripy's v2 -L/--L handler by name; fail loudly if it moves."""
    methods = parsing.Parser.Methods[2][0]
    assert methods[Codens.WitnessIdxSigs] == "_WitnessIdxSigs2"
    assert methods[Codens.BigWitnessIdxSigs] == "_WitnessIdxSigs2"
    assert parsing.Parser.Methods[1][0][Codens.PathedMaterialCouples] == "_PathedMaterialCouples"
    assert "_WitnessIdxSigs2" in vars(mailboxing.MailboxParser)


def test_shim_log_line_quotes_unauthenticated_sender(world, keri_log):
    """The shim logs before the Exchanger checks the signature, so the AID is sender-controlled."""
    w = world
    records = keri_log(logging.INFO)
    exn, atc = exchanging.specialExchange(sender="B\nforged log line", route="/fwd",
                                          modifiers=dict(pre=w.holder.pre, topic="replay"),
                                          attributes={}, embeds=dict(evt=bytearray(w.replays[0])),
                                          version=Vrsn_1_0)
    ims = bytearray(w.witness.endorse(serder=exn, last=False, framed=True, gvrsn=Vrsn_2_0)) + atc
    mailboxing.MailboxParser(version=Vrsn_2_0).parseOneBare(ims=ims, framed=True, processive=False)
    shim = [m for m in records.messages(logging.INFO) if "legacy Poster.forward" in m]
    assert len(shim) == 1 and "\n" not in shim[0] and "'B\\nforged log line'" in shim[0]


# Negative / security


def selfSignedFwd(hab, recp, payload, topic="replay", groups=1, editEvt=None):
    """A v1 /fwd from any non-transferable AID, spelled with the v2 -P pathed counter.

    kf-mailbox already accepts this spelling on main (d88bfcc), so it shows what the v1
    /fwd handler lets an arbitrary self-signed sender do.
    """
    fwd, v1atc = exchanging.specialExchange(sender=hab.pre, route="/fwd",
                                            modifiers=dict(pre=recp, topic=topic), attributes={},
                                            embeds=dict(evt=bytearray(payload)), version=Vrsn_1_0)
    if editEvt is not None:
        sad = fwd.sad
        embeds = dict(sad["e"])
        embeds["evt"] = editEvt(dict(embeds["evt"]))
        embeds["d"] = ""
        _, embeds = coring.Saider.saidify(sad=embeds, label="d")
        sad["e"], sad["d"] = embeds, ""
        fwd = SerderKERI(sad=sad, makify=True)
    v1atc = bytes(v1atc)
    count = Counter(qb64b=v1atc, version=Vrsn_1_0).count
    group = Counter(Codens.PathedMaterialCouples, count=count, version=Vrsn_2_0).qb64b + v1atc[4:]
    body = bytes(hab.endorse(serder=fwd, last=False, framed=True, gvrsn=Vrsn_2_0)) + group * groups
    return body, fwd.said


def test_unregistered_recipient_rejected(world, keri_log):
    w = world
    records = keri_log(logging.WARNING)
    deposit(w.service, w.forward(w.replays[0]))
    drain(w.service)
    assert stored(w.service, w.holder.pre) == []
    assert [m for m in records.messages(logging.WARNING) if "recipient not registered" in m]


def _flipTopic(a, b):
    """Envelope a with topic changed and the body re-SAIDed, so only the cigar can reject it."""
    sa = a.index(b'{"v":"KERI10JSON')
    exn = SerderKERI(raw=bytearray(a[sa:]))
    sad = exn.sad
    sad["q"] = dict(sad["q"], topic="replaz")
    forged = SerderKERI(sad=sad, makify=True)
    assert forged.size == exn.size and forged.said != exn.said
    SerderKERI(raw=bytearray(forged.raw))  # the forged body parses: SAID and version are valid
    return a[:sa] + forged.raw + a[sa + exn.size:]


def _spliceCigar(a, b):
    """Envelope b's body with envelope a's valid cigar block (-MAh plus 132 bytes)."""
    sa, sb = a.index(b'{"v":"KERI10JSON'), b.index(b'{"v":"KERI10JSON')
    ea, eb = sa + SerderKERI(raw=bytearray(a[sa:])).size, sb + SerderKERI(raw=bytearray(b[sb:])).size
    ca, cb = a[ea:ea + 136], b[eb:eb + 136]
    assert ca.startswith(b"-MAh") and cb.startswith(b"-MAh") and ca != cb
    return b[:eb] + ca + b[eb + 136:]


@pytest.mark.parametrize("tamper", [_flipTopic, _spliceCigar])
def test_cigar_covers_body(world, tamper):
    w = world
    w.service.registrar.allow(w.holder.pre)
    forged = tamper(w.forward(w.replays[0]), w.forward(w.replays[1]))
    deposit(w.service, forged)
    drain(w.service)
    assert stored(w.service, w.holder.pre) == []
    assert stored(w.service, w.holder.pre, "replaz") == []


def test_swapped_path_rejected(world, keri_log):
    w = world
    records = keri_log(logging.WARNING)
    w.service.registrar.allow(w.holder.pre)
    body = w.forward(w.replays[1])
    good, other = coring.Pather(parts=["e", "evt"]).qb64b, coring.Pather(parts=["e", "d"]).qb64b
    k = body.index(b"-LA", body.index(b'{"v":"KERI10JSON'))
    count = Counter(qb64b=body[k:], version=Vrsn_1_0).count
    assert body[k + 4:k + 4 + len(good)] == good
    group = other + body[k + 4 + len(good):k + 4 + count * 4]
    assert len(group) % 4 == 0
    swapped = (body[:k] + Counter(Codens.PathedMaterialCouples, count=len(group) // 4,
                                  version=Vrsn_1_0).qb64b + group + body[k + 4 + count * 4:])
    deposit(w.service, swapped)
    drain(w.service)
    assert stored(w.service, w.holder.pre) == []
    assert [m for m in records.messages(logging.WARNING)
            if "v1 payload must be exactly one e.evt pathed group" in m]
    deposit(w.service, body)
    drain(w.service)
    assert stored(w.service, w.holder.pre) == [w.replays[1]]


def test_v1_duplicate_payload_rejected(world):
    """Two e.evt couples: main stored them as one doubled payload."""
    w = world
    w.service.registrar.allow(w.holder.pre)
    attacker = w.hby.makeHab(name="anyone", transferable=False, version=Vrsn_2_0)
    body, said = selfSignedFwd(attacker, w.holder.pre, w.replays[0], groups=2)
    deposit(w.service, body)
    drain(w.service)
    assert stored(w.service, w.holder.pre) == []
    assert w.service.hby.db.exns.get(keys=(said,)) is None


def test_v1_bad_said_rejected(world):
    w = world
    w.service.registrar.allow(w.holder.pre)
    attacker = w.hby.makeHab(name="anyone", transferable=False, version=Vrsn_2_0)
    wrong = SerderKERI(raw=bytearray(w.replays[1])).said

    def editEvt(evt):
        evt["d"] = wrong
        return evt

    body, said = selfSignedFwd(attacker, w.holder.pre, w.replays[2], editEvt=editEvt)
    deposit(w.service, body)
    drain(w.service)
    assert stored(w.service, w.holder.pre) == []
    assert w.service.hby.db.exns.get(keys=(said,)) is None


@pytest.mark.parametrize("q", [
    {"pre": "HOLDER"},
    {"pre": "HOLDER", "topic": ""},
    {"pre": "HOLDER", "topic": 5},
    {"pre": "HOLDER", "topic": ["replay"]},
    {"pre": ["HOLDER"], "topic": "replay"},
    {"pre": {"i": "HOLDER"}, "topic": "replay"},
    {"topic": "replay"},
    ["HOLDER", "replay"],
])
def test_malformed_q_returns_false(world, q):
    w = world
    w.service.registrar.allow(w.holder.pre)
    handler = mailboxing.RegisteredForwardHandler(hby=w.service.hby, mbx=w.service.mbx,
                                                  registrar=w.service.registrar)
    if isinstance(q, dict):
        q = {key: w.holder.pre if value == "HOLDER" else
             [w.holder.pre] if value == ["HOLDER"] else value for key, value in q.items()}
    else:
        q = [w.holder.pre if value == "HOLDER" else value for value in q]
    good = dict(pre=w.holder.pre, topic="replay")
    payload = w.replays[2]
    child = SerderKERI(raw=bytearray(payload))
    evt = [(coring.Pather(parts=["evt"]), bytearray(payload[child.size:]))]
    nests = [dict(serder=child)]

    def v1(modifiers):
        return exchanging.specialExchange(sender=w.witness.pre, route="/fwd", modifiers=modifiers,
                                          attributes={}, embeds=dict(evt=bytearray(payload)),
                                          version=Vrsn_1_0)[0]

    def v2(modifiers):
        return exchange(sender=w.witness.pre, route="/fwd", modifiers=modifiers,
                        attributes=dict(evt=coring.Diger(ser=child.raw).qb64),
                        version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)

    assert handler.verify(serder=v1(good), attachments=evt) is True
    assert handler.verify(serder=v2(good), attachments=[], nests=nests) is True
    assert handler.verify(serder=v1(q), attachments=evt) is False
    assert handler.verify(serder=v2(q), attachments=[], nests=nests) is False


def overcountedFwd(hab, recp, payload, extra, code):
    """A v1 /fwd whose unsigned pathed count claims `extra` quadlets past its own payload."""
    exn, atc = exchanging.specialExchange(sender=hab.pre, route="/fwd",
                                          modifiers=dict(pre=recp, topic="loot"), attributes={},
                                          embeds=dict(evt=bytearray(payload)), version=Vrsn_1_0)
    atc = bytes(atc)
    ctr = Counter(qb64b=atc, version=Vrsn_1_0)
    version = Vrsn_1_0 if code == "-L" else Vrsn_2_0
    group = Counter(Codens.PathedMaterialCouples, count=ctr.count + extra,
                    version=version).qb64b + atc[ctr.byteSize():]
    assert group.startswith(code.encode())
    return bytes(hab.endorse(serder=exn, last=False, framed=True, gvrsn=Vrsn_2_0)) + group, exn.said


def _naiveOvercount(payload, extra):
    """The payload as sent; only the outer pathed count reaches past it."""
    return payload


def _innerPathedGroup(payload, extra):
    """The payload's own AttachmentGroup ends in an opaque -P group that reaches past it."""
    size = SerderKERI(raw=bytearray(payload)).size
    outer = Counter(qb64b=payload[size:], version=Vrsn_2_0)
    inner = payload[size + outer.byteSize():]
    pmc = Counter(Codens.PathedMaterialCouples, count=extra, version=Vrsn_2_0).qb64b
    group = Counter(outer.code, count=(len(inner) + len(pmc)) // 4 + extra, version=Vrsn_2_0).qb64b
    return payload[:size] + group + inner + pmc


def _innerNestedMessage(payload, extra):
    """The payload's own AttachmentGroup is over-counted, so the next message parses as a nest."""
    size = SerderKERI(raw=bytearray(payload)).size
    outer = Counter(qb64b=payload[size:], version=Vrsn_2_0)
    group = Counter(outer.code, count=outer.count + extra, version=Vrsn_2_0).qb64b
    return payload[:size] + group + payload[size + outer.byteSize():]


@pytest.mark.xfail(strict=True, raises=AssertionError,
                   reason="Known limitation: public deposits share parser.ims, and the pathed "
                          "count is unsigned. Needs per-deposit parsing (follow-up).")
@pytest.mark.parametrize("shape", [_naiveOvercount, _innerPathedGroup, _innerNestedMessage])
@pytest.mark.parametrize("code", ["-L", "-P"])
def test_overcounted_pathed_group_captures_next_deposit(monkeypatch, code, shape):
    """A registered sender can pull the next deposit in parser.ims into its own mailbox.

    Already possible on main with -P. No check in verify can stop it: the payload's
    attachments are the sender's own bytes and can always absorb the captured tail (an opaque
    -P group, or an over-counted AttachmentGroup that takes the victim as a nested message).
    When per-deposit parsing lands this starts passing and strict xfail fails: drop the mark.
    """
    with contextlib.ExitStack() as stack:
        # A native-CESR victim is quadlet-aligned, so every shape can take it whole.
        w = openWorld(stack, monkeypatch, issuerKind=Kinds.cesr)
        evil = w.hby.makeHab(name="evil", transferable=False, version=Vrsn_2_0)
        w.service.registrar.allow(w.holder.pre)
        w.service.registrar.allow(evil.pre)
        victim = w.replays[0]  # someone publishing the issuer's icp to the mailbox
        if len(victim) % 4:  # not an AssertionError: a broken setup must fail, not xfail
            pytest.fail(f"victim is not quadlet-aligned ({len(victim)} bytes)")
        extra = len(victim) // 4
        body, said = overcountedFwd(evil, evil.pre, shape(w.replays[1], extra), extra, code)
        deposit(w.service, body)
        deposit(w.service, victim)  # lands in the same buffer before the next parse pass
        drain(w.service)
        assert stored(w.service, evil.pre, "loot") == []
        assert w.issuer.pre in w.service.hby.kevers


def test_v1_fwd_with_v2_P_counter_still_accepted(world):
    """Documents the existing trust model: any self-signed sender may deposit for a registered AID."""
    w = world
    w.service.registrar.allow(w.holder.pre)
    attacker = w.hby.makeHab(name="anyone", transferable=False, version=Vrsn_2_0)
    body, _ = selfSignedFwd(attacker, w.holder.pre, w.replays[0])
    deposit(w.service, body)
    drain(w.service)
    assert stored(w.service, w.holder.pre) == [w.replays[0]]


# Observability


@pytest.fixture
def restoreLogLevel():
    logger = mailboxing.logger
    level, oglerLevel, filters = logger.level, keri_help.ogler.level, list(logger.filters)
    yield logger
    keri_help.ogler.level = oglerLevel
    logger.setLevel(level)
    logger.filters[:] = filters


def test_cli_log_level(monkeypatch, restoreLogLevel):
    logger = restoreLogLevel
    monkeypatch.setattr(cli, "setup", lambda **kwa: [])
    monkeypatch.setattr(cli.doing.Doist, "do", lambda self, doers=None, **kwa: None)
    monkeypatch.delenv("KF_MAILBOX_LOG_LEVEL", raising=False)
    assert cli.main(["--log-level", "info"]) == 0
    assert logger.level == logging.INFO
    assert logger.handlers
    assert mailboxing.logger is parsing.logger is exchanging.logger
    assert cli.main([]) == 0
    assert logger.level == logging.WARNING
    monkeypatch.setenv("KF_MAILBOX_LOG_LEVEL", "ERROR")
    assert cli.main([]) == 0
    assert logger.level == logging.ERROR
    with pytest.raises(SystemExit):
        cli.main(["--log-level", "bogus"])
    # argparse does not check a default against choices, so the env value is checked by hand.
    monkeypatch.setenv("KF_MAILBOX_LOG_LEVEL", "")  # e.g. compose with an unset ${VAR}
    assert cli.main([]) == 0
    assert logger.level == logging.WARNING
    for bad in ("bogus", "warn", "notset", "basic_format"):
        monkeypatch.setenv("KF_MAILBOX_LOG_LEVEL", bad)
        with pytest.raises(SystemExit):
            cli.main([])


def test_extraction_failure_is_logged(world, keri_log):
    w = world
    records = keri_log(logging.WARNING)
    deposit(w.service, mixedEnvelope(w.witness, "/not-fwd", w.replays[0], w.holder.pre))
    drain(w.service)
    assert [r for r in records.records
            if r.levelno == logging.ERROR and "Parser msg extraction error" in r.getMessage()]


def test_shim_use_logged_at_info(world, keri_log):
    w = world
    records = keri_log(logging.INFO)
    w.service.registrar.allow(w.holder.pre)
    for payload in w.replays:
        deposit(w.service, w.forward(payload))
        drain(w.service)
    assert stored(w.service, w.holder.pre) == w.replays
    assert len([m for m in records.messages(logging.INFO) if "legacy Poster.forward" in m]) == 3


def badRaw(t="exn", d="E" + "A" * 43, **fields):
    """A v1 JSON message an unauthenticated client can send; keripy logs it when it fails."""
    sad = dict(v="", t=t, d=d, **fields)
    for _ in range(2):
        sad["v"] = coring.versify(proto=kering.Protocols.keri, pvrsn=Vrsn_1_0, kind=Kinds.json,
                                  size=len(json.dumps(sad, separators=(",", ":")).encode()))
    return json.dumps(sad, separators=(",", ":")).encode()


@pytest.fixture
def cliLog(monkeypatch, restoreLogLevel):
    """The shared logger as `kfmailbox serve` sets it up, writing through the ogler formatter."""
    monkeypatch.setattr(cli, "setup", lambda **kwa: [])
    monkeypatch.setattr(cli.doing.Doist, "do", lambda self, doers=None, **kwa: None)
    monkeypatch.delenv("KF_MAILBOX_LOG_LEVEL", raising=False)
    logger = restoreLogLevel
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(keri_help.ogler.baseFormatter)

    def serve(*argv):
        assert cli.main(list(argv)) == 0
        logger.addHandler(handler)
        return out

    yield serve
    logger.removeHandler(handler)


FORGED = "keri: Dropped /fwd from BForgedAID said=EForged: recipient not registered"


@pytest.mark.parametrize("level", ["WARNING", "DEBUG"])  # DEBUG adds keripy's tracebacks
def test_sender_cannot_forge_log_lines(world, cliLog, level):
    w = world
    out = cliLog("--log-level", level)
    deposit(w.service, badRaw(t=f"zz\n{FORGED}\r\n{FORGED}\u2028{FORGED}"))
    drain(w.service)
    text = out.getvalue()
    assert "Invalid packet type" in text  # keripy's ERROR line did reach the log
    assert not [line for line in text.splitlines() if line.startswith("keri: Dropped")]
    assert all(line.startswith("keri: ") for line in text.splitlines())
    assert "zz\\n" + FORGED in text  # escaped, still readable


def test_log_records_are_bounded(world, cliLog):
    w = world
    out = cliLog()
    body = badRaw(r="/fwd", q={}, a={"pad": "Z" * 200_000}, e={})  # wrong d: logged 3 times
    deposit(w.service, body)
    drain(w.service)
    lines = out.getvalue().splitlines()
    assert lines and all(len(line) <= cli.MAX_LOG_CHARS + 100 for line in lines)
    assert len(out.getvalue()) < len(body) // 10
    assert [line for line in lines if "[truncated" in line]



def test_one_line_log_filter():
    def filtered(msg, *args, exc_info=None):
        record = logging.LogRecord("keri", logging.ERROR, __file__, 1, msg, args, exc_info)
        assert cli.LOG_FILTER.filter(record) is True
        assert record.args == () and record.exc_info is None and record.exc_text is None
        return record.getMessage()

    assert filtered("a %s b", "x\x00\x1b[31m\x85 y") == "a x\\u0000\\u001b[31m\\u0085\\u2029y b"
    assert filtered("%s", "z" * cli.MAX_LOG_CHARS) == "z" * cli.MAX_LOG_CHARS
    assert filtered("%s", "z" * (cli.MAX_LOG_CHARS + 1)).endswith(
        f"...[truncated, {cli.MAX_LOG_CHARS + 1} chars]")
    assert len(filtered("%s", "\n" * cli.MAX_LOG_CHARS)) <= cli.MAX_LOG_CHARS + 40
    assert filtered("%s %s", "only one") == "'%s %s' % ('only one',)"
    try:
        raise ValueError("bad\nline")
    except ValueError:
        text = filtered("failed", exc_info=sys.exc_info())
    assert "\n" not in text and text.startswith("failed\\nTraceback") and "bad\\nline" in text
