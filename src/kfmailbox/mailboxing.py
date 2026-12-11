# -*- encoding: utf-8 -*-
"""
kfmailbox.mailboxing module

One operator mailbox with per-account registration.

kf-boot allocates an account onto this service. Deposit and poll stay here,
not on the witness and not inside kf-boot.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit

import falcon
from hio.base import doing
from hio.core import http
from hio.help import decking
from keri import help, kering
from keri.app import forwarding, habbing, storing
from keri.app.indirecting import HttpEnd, createHttpServer
from keri.core import coring, eventing, parsing, serdering
from keri.db import dbing, koming
from keri.end.ending import OOBI_AID_HEADER, OOBIEnd
from keri.help import helping
from keri.peer import exchanging

logger = help.ogler.getLogger()


def _normalizeCorsOrigin(origin: str) -> str:
    """Return the HTTP(S) origin in the form sent by browsers."""
    match = re.fullmatch(
        r"(https?)://([a-z0-9._-]+|\[[0-9a-f:.]+\])(?::([0-9]+))?",
        origin, re.IGNORECASE | re.ASCII,
    )
    if not match:
        raise ValueError(f"Expected an HTTP(S) origin, got {origin!r}.")
    scheme, host, port_text = match.groups()
    scheme, host = scheme.lower(), host.lower()
    if host.startswith("["):
        address = IPv6Address(host[1:-1])
        host = f"[{address}]"
        if address.ipv4_mapped is not None:
            # Browsers serialize mapped IPv4 addresses as two hexadecimal groups.
            high, low = divmod(int(address.ipv4_mapped), 65536)
            host = f"[::ffff:{high:x}:{low:x}]"
    elif re.search(r"(?:^|\.)(?:[0-9]+|0x[0-9a-f]*)\.?$", host):
        host = str(IPv4Address(host))
    if port_text is None:
        return f"{scheme}://{host}"
    port = int(port_text)
    if port > 65535:
        raise ValueError(f"Invalid port in CORS origin {origin!r}.")
    return publicUrl(scheme, host, port)


class PublicCORS(falcon.CORSMiddleware):
    """Apply the browser policy to public mailbox responses."""

    def __init__(self, origins):
        allowed = [entry.strip() for entry in origins.split(",") if entry.strip()]
        if not allowed:
            raise ValueError("At least one CORS origin is required.")
        super().__init__(
            allow_origins="*" if allowed == ["*"] else [_normalizeCorsOrigin(origin) for origin in allowed],
            expose_headers=("cesr-attachment", "keri-aid", "cesr-date"),
        )

    def process_response(self, req, resp, resource, req_succeeded):
        super().process_response(req, resp, resource, req_succeeded)
        resp.append_header("Vary", "Origin")
        if resp.content_type == "text/event-stream":
            resp.set_header("X-Accel-Buffering", "no")


@dataclass
class AccountRegistration:
    aid: str = ""


class Registrar(dbing.LMDBer):
    """Accounts allowed to use this mailbox operator."""

    TailDirPath = ""
    AltTailDirPath = ".kf-mailbox"
    TempPrefix = "kf_mailbox_"

    def __init__(self, name="kf-mailbox", headDirPath=None, reopen=True, **kwa):
        self.accounts = None
        super().__init__(name=name, headDirPath=headDirPath, reopen=reopen, **kwa)

    def reopen(self, **kwa):
        super().reopen(**kwa)
        self.accounts = koming.Komer(
            db=self,
            subkey="acct.",
            klas=AccountRegistration,
        )

    def allow(self, aid: str) -> None:
        self.accounts.pin(keys=(aid,), val=AccountRegistration(aid=aid))

    def allowed(self, aid: str) -> bool:
        return self.accounts.get(keys=(aid,)) is not None

    def drop(self, aid: str) -> bool:
        if not self.allowed(aid):
            return False
        self.accounts.rem(keys=(aid,))
        return True


class RegisteredForwardHandler(forwarding.ForwardHandler):
    """Store /fwd bodies only for accounts kf-boot has registered."""

    _V1_EVT_PATH = coring.Pather(parts=["evt"]).qb64  # Exchanger strips the leading "e"

    def __init__(self, hby, mbx, registrar: Registrar):
        super().__init__(hby=hby, mbx=mbx)
        self.registrar = registrar

    def verify(self, serder, attachments=None, nests=None):
        """Accept a /fwd only for a registered recipient and exactly one bound payload.

        Runs after the Exchanger has verified the sender's signature on the exn body. For v2,
        keripy's ForwardHandler binds the single nested payload to ``a.evt``. For v1, require
        the same here: one ``e.evt`` pathed group and a SAID-valid ``e.evt``. keripy
        Poster.forward always sends exactly that.

        Not checked, and not checkable here: the pathed group's count is unsigned, and public
        deposits share ``parser.ims``, so a registered sender can over-count it and pull the
        next deposit into its own payload (already true on main with ``-P``). The payload's
        attachments are the sender's own bytes, so they can always absorb the captured tail.
        Only parsing each deposit on its own closes that. See the known-limitation tests.
        """
        if not super().verify(serder, attachments=attachments, nests=nests):
            return self._reject(serder, "envelope check failed")
        modifiers = serder.ked.get("q") or {}
        if not isinstance(modifiers, dict):
            return self._reject(serder, "malformed q")
        receiver, topic = modifiers.get("pre"), modifiers.get("topic")
        if not isinstance(receiver, str) or not receiver or not self.registrar.allowed(receiver):
            return self._reject(serder, "recipient not registered")
        if not isinstance(topic, str) or not topic:
            return self._reject(serder, "missing topic")
        if serder.pvrsn.major >= 2:
            return True  # v2 nest/digest binding already checked by super()
        embeds = serder.ked.get("e")
        if not isinstance(embeds, dict) or not isinstance(embeds.get("evt"), dict):
            return self._reject(serder, "no e.evt payload")
        if not attachments or len(attachments) != 1 or attachments[0][0].qb64 != self._V1_EVT_PATH:
            return self._reject(serder, "v1 payload must be exactly one e.evt pathed group")
        try:
            serdering.SerderKERI(sad=embeds["evt"])  # verify=True: SAID must match
        except Exception:
            return self._reject(serder, "e.evt SAID invalid")
        return True

    @staticmethod
    def _reject(serder, reason):
        # Fixed reasons only: no sender-controlled bytes or exception text in the log.
        logger.warning("Dropped /fwd from %s said=%s: %s", serder.pre, serder.said, reason)
        return False


class MailboxParser(parsing.Parser):
    """Public-intake parser that also reads keripy ``Poster.forward`` envelopes.

    keripy Poster.forward (forwarding.py, unchanged bd5a0bb..84ef932) builds a v1 ``/fwd``
    exn with specialExchange(version=Vrsn_1_0), whose embed counter is always the v1
    PathedMaterialCouples code ``-L`` (``--L`` when big), then endorses it with v2-genus
    attachments (hab.endorse(gvrsn=Vrsn_2_0)). Under the v2 genus ``-L``/``--L`` are
    (Big)WitnessIdxSigs, which an exn never uses. For a v1 exn on /fwd only, read that
    group as pathed material (same byte count); everything else parses as before.
    Only how that counter is read changes: the Exchanger still checks the signature, and
    RegisteredForwardHandler.verify still checks the recipient and binds a v1 body to
    exactly one SAID-valid ``e.evt``, so keep that check when removing this shim.
    Remove once deployed witnesses no longer run keripy <= 84ef932. See kf-mailbox#3.
    """

    def _WitnessIdxSigs2(self, exts, ims, ctr, cold, abort):
        serder = exts.serder
        if (isinstance(serder, serdering.SerderKERI)
                and serder.pvrsn.major == kering.Vrsn_1_0.major
                and serder.ilk == kering.Ilks.exn
                and serder.ked.get("r") == forwarding.ForwardHandler.resource):
            # Not yet authenticated: the Exchanger checks the signature later, so quote the AID.
            logger.info("Reading v1 pathed counter %s on legacy Poster.forward /fwd from %r said=%s",
                        ctr.name, serder.pre, serder.said)
            return (yield from self._PathedMaterialCouples(exts=exts, ims=ims, ctr=ctr,
                                                           cold=cold, abort=abort))
        return (yield from super()._WitnessIdxSigs2(exts=exts, ims=ims, ctr=ctr,
                                                    cold=cold, abort=abort))


class MailboxStart(doing.DoDoer):
    """Parse the public CESR intake and hand mailbox queries to the HTTP stream."""

    def __init__(self, hab, parser, kvy, exc, cues=None, queries=None, **opts):
        self.hab = hab
        self.parser = parser
        self.kvy = kvy
        self.exc = exc
        self.cues = cues if cues is not None else decking.Deck()
        self.queries = queries if queries is not None else decking.Deck()
        super().__init__(
            doers=[
                doing.doify(self.msgDo),
                doing.doify(self.escrowDo),
                doing.doify(self.cueDo),
            ],
            **opts,
        )

    def msgDo(self, tymth=None, tock=0.0, **kwa):
        self.wind(tymth)
        self.tock = tock
        yield self.tock
        done = yield from self.parser.parsator(local=False)
        return done

    def escrowDo(self, tymth=None, tock=0.0, **kwa):
        self.wind(tymth)
        self.tock = tock
        yield self.tock
        while True:
            self.kvy.processEscrows()
            self.exc.processEscrow()
            yield self.tock

    def cueDo(self, tymth=None, tock=0.0, **kwa):
        self.wind(tymth)
        self.tock = tock
        yield self.tock
        while True:
            while self.cues:
                cue = self.cues.popleft()
                if cue.get("kin") == "stream":
                    self.queries.append(cue)
                yield self.tock
            yield self.tock


class MailboxCollectionEnd:
    """``POST /mailboxes`` registers a controller AID on the shared operator."""

    def __init__(self, service: "MailboxService"):
        self.service = service

    def on_post(self, req, rep):
        body = req.get_media()
        aid = body.get("aid") if isinstance(body, dict) else None
        if not aid:
            raise falcon.HTTPBadRequest(description="missing AID for mailbox registration")
        try:
            prefixer = coring.Prefixer(qb64=aid)
        except Exception as ex:
            raise falcon.HTTPBadRequest(description=f"invalid AID for mailbox registration: {ex}") from ex

        self.service.registrar.allow(prefixer.qb64)
        rep.status = falcon.HTTP_200
        rep.content_type = "application/json"
        rep.data = json.dumps(self.service.allocation(prefixer.qb64)).encode("utf-8")


class MailboxResourceEnd:
    """``DELETE /mailboxes/{aid}`` drops one account registration.

    The path is the controller AID, not the operator AID. The operator stays up
    so other accounts on this mailbox keep working.
    """

    def __init__(self, service: "MailboxService"):
        self.service = service

    def on_delete(self, _req, rep, aid):
        try:
            prefixer = coring.Prefixer(qb64=aid)
        except Exception as ex:
            raise falcon.HTTPBadRequest(description=f"invalid AID for mailbox registration: {ex}") from ex
        if not self.service.registrar.drop(prefixer.qb64):
            raise falcon.HTTPNotFound(description=f"mailbox registration for {prefixer.qb64} was not found")
        rep.status = falcon.HTTP_204


class HealthEnd:
    @staticmethod
    def on_get(_req, rep):
        rep.status = falcon.HTTP_NO_CONTENT


class MailboxOOBIEnd(OOBIEnd):
    """Serve a registered recipient's signed authorization for this mailbox."""

    def __init__(self, service):
        super().__init__(hby=service.hby, default=service.hab.pre)
        self.service = service

    def on_get(self, req, rep, aid=None, role=None, eid=None):
        if aid is None or aid in self.hby.prefixes:
            return super().on_get(req, rep, aid=aid, role=role, eid=eid)

        hab = self.service.hab
        kever = self.hby.kevers[aid] if aid in self.hby.kevers else None
        end = self.hby.db.ends.get(keys=(aid, kering.Roles.mailbox, hab.pre))
        if (role not in (None, kering.Roles.mailbox)
                or eid not in (None, hab.pre)
                or not self.service.registrar.allowed(aid)
                or kever is None or not self.hby.db.fullyWitnessed(kever.serder)
                or end is None or not end.allowed):
            raise falcon.HTTPNotFound(description="mailbox introduction is not available")

        version = self.hby.version
        stream = hab.replay(pre=aid, gvrsn=version)
        stream.extend(hab.replay(gvrsn=version))
        stream.extend(hab.loadLocScheme(eid=hab.pre, gvrsn=version))
        stream.extend(hab.loadEndRole(cid=aid, eid=hab.pre,
                                      role=kering.Roles.mailbox, gvrsn=version))
        rep.status = falcon.HTTP_200
        rep.set_header(OOBI_AID_HEADER, aid)
        rep.content_type = "application/cesr"
        rep.data = bytes(stream)


def publicUrl(scheme: str, host: str, port: int) -> str:
    if (scheme == kering.Schemes.http and port == 80) or (scheme == kering.Schemes.https and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


class MailboxService(doing.DoDoer):
    """Shared mailbox operator plus the account registry kf-boot drives."""

    def __init__(
        self,
        *,
        base="",
        temp=False,
        headDirPath=None,
        scheme=kering.Schemes.http,
        host="127.0.0.1",
        port=6732,
        publicHost=None,
        publicPort=None,
        corsAllowOrigins="*",
    ):
        self.scheme = scheme
        self.host = host
        self.port = port
        self.publicHost = publicHost or host
        self.publicPort = port if publicPort is None else publicPort
        self.url = publicUrl(scheme, self.publicHost, self.publicPort)
        cors = PublicCORS(corsAllowOrigins)

        self.registrar = Registrar(name="kf-mailbox", headDirPath=headDirPath, temp=temp, base=base)
        self.hby = habbing.Habery(
            name="kf-mailbox",
            base=base,
            temp=temp,
            headDirPath=headDirPath,
            version=kering.Vrsn_2_0,
        )
        self.hab = self.hby.habByName("operator")
        if self.hab is None:
            self.hab = self.hby.makeHab(
                name="operator",
                transferable=False,
                version=kering.Vrsn_2_0,
            )

        self.mbx = storing.Mailboxer(name=self.hab.name, temp=temp, base=base)
        self.qrycues = decking.Deck()
        cues = decking.Deck()
        forwarder = RegisteredForwardHandler(hby=self.hby, mbx=self.mbx, registrar=self.registrar)
        self.exc = exchanging.Exchanger(hby=self.hby, handlers=[forwarder])
        self.kvy = eventing.Kevery(db=self.hby.db, lax=True, local=False, rvy=self.hby.rvy, cues=cues)
        self.kvy.registerReplyRoutes(router=self.hby.rtr)
        self.parser = MailboxParser(
            framed=True,
            kvy=self.kvy,
            exc=self.exc,
            rvy=self.hby.rvy,
            version=kering.Vrsn_2_0,
        )
        self.hab.kvy = self.kvy
        self.hab.psr = self.parser
        self._publishLocation()

        self.httpEnd = HttpEnd(rxbs=self.parser.ims, mbx=self.mbx, qrycues=self.qrycues)
        self.bootApp = falcon.App()
        self.bootApp.add_route("/mailboxes", MailboxCollectionEnd(self))
        self.bootApp.add_route("/mailboxes/{aid}", MailboxResourceEnd(self))
        self.bootApp.add_route("/health", HealthEnd())

        self.publicApp = falcon.App(middleware=cors)
        self.publicApp.add_route("/", self.httpEnd)
        oobi = MailboxOOBIEnd(self)
        self.publicApp.add_route("/oobi", oobi)
        self.publicApp.add_route("/oobi/{aid}", oobi)
        self.publicApp.add_route("/oobi/{aid}/{role}", oobi)
        self.publicApp.add_route("/oobi/{aid}/{role}/{eid}", oobi)

        starter = MailboxStart(
            hab=self.hab,
            parser=self.parser,
            kvy=self.kvy,
            exc=self.exc,
            cues=cues,
            queries=self.qrycues,
        )
        super().__init__(doers=[starter])

    def _publishLocation(self) -> None:
        stamp = helping.nowIso8601()
        msgs = bytearray()
        msgs.extend(
            self.hab.makeEndRole(
                eid=self.hab.pre,
                role=kering.Roles.controller,
                stamp=stamp,
            )
        )
        msgs.extend(
            self.hab.makeLocScheme(
                url=self.url,
                scheme=self.scheme,
                stamp=stamp,
            )
        )
        self.hab.psr.parse(ims=msgs)

    def allocation(self, aid: str) -> dict:
        return {
            "cid": aid,
            "eid": self.hab.pre,
            "name": "kf-mailbox",
            "oobis": [f"{self.url}/oobi/{self.hab.pre}/controller"],
            "status": "allocated",
            "url": self.url,
        }

    def close(self, clear=False) -> None:
        self.mbx.close()
        self.hby.close(clear=clear)
        self.registrar.close(clear=clear)


def setup(
    bootHost="127.0.0.1",
    bootPort=6731,
    base="",
    temp=False,
    headDirPath=None,
    host="127.0.0.1",
    port=6732,
    scheme=None,
    publicUrlValue=None,
    keypath=None,
    certpath=None,
    cafilepath=None,
    corsAllowOrigins="*",
):
    """Build boot and public HTTP servers around one mailbox operator.

    Parameters:
        bootHost (str): management API bind host.
        bootPort (int): management API bind port.
        publicUrlValue (str | None): URL wallets should use. When omitted,
            the public bind host and port are advertised.
    """
    publicHost = host
    publicPort = port
    publicScheme = scheme or kering.Schemes.http
    if publicUrlValue:
        parts = urlsplit(publicUrlValue)
        publicScheme = parts.scheme or publicScheme
        publicHost = parts.hostname or publicHost
        publicPort = parts.port or (443 if publicScheme == kering.Schemes.https else 80)

    service = MailboxService(
        base=base,
        temp=temp,
        headDirPath=headDirPath,
        scheme=publicScheme,
        host=host,
        port=port,
        publicHost=publicHost,
        publicPort=publicPort,
        corsAllowOrigins=corsAllowOrigins,
    )
    bootServer = createHttpServer(host=bootHost, port=bootPort, app=service.bootApp, keypath=keypath, certpath=certpath, cafilepath=cafilepath)
    publicServer = createHttpServer(host=host, port=port, app=service.publicApp, keypath=keypath, certpath=certpath, cafilepath=cafilepath)
    doers = [
        service,
        http.ServerDoer(server=bootServer),
        http.ServerDoer(server=publicServer),
    ]
    return doers
