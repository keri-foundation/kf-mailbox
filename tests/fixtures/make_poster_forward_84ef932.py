# -*- encoding: utf-8 -*-
"""Regenerate ``poster_forward_84ef932.json``: real keripy 84ef932 ``Poster.forward`` wire bytes.

witness-hk 126aafa pins keripy 84ef932faa9c9609aa9576256f6bb64982fbaaba. Its Respondant answers
a holder's ``logs`` query by calling ``Poster.forward(..., topic="replay")`` for every event of
the queried KEL, and that sends a v1 ``/fwd`` exn with v2-genus attachments (kf-mailbox#3).
This script drives the unmodified keripy 84ef932 ``Poster.forward`` and steps the real
``HTTPMessenger.msgDo`` once per envelope to capture the exact HTTP requests it puts on the wire.

It must run against keripy 84ef932, not this project's keripy, for example::

    uv run --isolated --no-project --python 3.14 \\
        --with "keri @ git+https://github.com/WebOfTrust/keripy.git@84ef932faa9c9609aa9576256f6bb64982fbaaba" \\
        python tests/fixtures/make_poster_forward_84ef932.py tests/fixtures/poster_forward_84ef932.json

The output is not byte-for-byte reproducible (fresh salts and timestamps), and the tests do not
depend on exact bytes: any regeneration exercises the same envelope shape.

Wiring follows witness-hk 126aafa ``witnessing.py``: ``Habery(version=Vrsn_2_0)`` and a witness
hab from ``makeHab(transferable=False, version=Vrsn_2_0, kind=...)``. Two witnesses are captured:

* ``cesr``: ``kind=Kinds.cesr`` as witness-hk deploys it. The stream starts with native CESR,
  so ``HTTPMessenger`` sends each envelope as one ``PUT /``.
* ``json``: ``kind=Kinds.json`` as in the issue report. Each envelope is split into several
  ``POST /`` requests with ``CESR-ATTACHMENT`` headers. Only the last event is captured.

Payloads come from ``db.clonePreIter(pre, fn=0, version=kever.serder.pvrsn)``, which is what
Kevery builds for a ``logs`` query.
"""
import base64
import json
import sys

from keri import kering
from keri.app import agenting, forwarding, habbing
from keri.core import eventing
from keri.core.serdering import SerderKERI
from keri.help import helping

KERIPY = "84ef932faa9c9609aa9576256f6bb64982fbaaba"
MAILBOX = "BCXrMBmT5d6BgCxEc_AxBCLzudGMvDvsGX07QXnBFQH6"  # placeholder mailbox operator AID
MAILBOX_URL = "http://127.0.0.1:6732"


def capture(poster, witness, holder, payload):
    """Run Poster.forward once and return the HTTP requests its HTTPMessenger would send."""
    messengers = []
    real = forwarding.messengerFrom

    def recording(hab, pre, urls):
        messenger = real(hab=hab, pre=pre, urls=urls)
        messengers.append(messenger)
        return messenger

    forwarding.messengerFrom = recording
    try:
        raw = bytearray(payload)
        serder = SerderKERI(raw=raw)
        del raw[:serder.size]
        forward = poster.forward(witness, {MAILBOX: {kering.Schemes.http: MAILBOX_URL}},
                                 recp=holder, serder=serder, atc=raw, topic="replay")
        next(forward)  # stops after the envelope is queued on the messenger
    finally:
        forwarding.messengerFrom = real
    messenger, = messengers
    assert isinstance(messenger, agenting.HTTPMessenger)
    sending = messenger.msgDo(tymth=lambda: 0.0, tock=0.0)
    next(sending)
    next(sending)
    return [dict(method=request["method"],
                 headers={key: value.decode() if isinstance(value, (bytes, bytearray)) else str(value)
                          for key, value in request["headers"].items() if key != "Content-Length"},
                 body=base64.b64encode(bytes(request["body"])).decode())
            for request in messenger.client.requests]


def main(out):
    with habbing.openHby(name="witness", temp=True, version=kering.Vrsn_2_0) as hby, \
            habbing.openHab(name="holder", temp=True, version=kering.Vrsn_2_0) as (_, holder), \
            habbing.openHab(name="issuer", temp=True, version=kering.Vrsn_2_0) as (_, issuer):
        issuer.rotate()
        issuer.interact(data=[])
        hby.psr.parse(ims=bytearray(issuer.replay(gvrsn=kering.Vrsn_2_0)), local=False)
        kever = hby.kevers[issuer.pre]
        payloads = [bytes(msg) for msg in hby.db.clonePreIter(pre=issuer.pre, fn=0,
                                                               version=kever.serder.pvrsn)]
        poster = forwarding.Poster(hby=hby)  # Respondant: version defaults to hby.version (v2)
        poster.extend = lambda doers: None
        fixture = dict(keripy=KERIPY, generator="tests/fixtures/make_poster_forward_84ef932.py",
                       holder=holder.pre, topic="replay",
                       payloads=[base64.b64encode(payload).decode() for payload in payloads],
                       witnesses={})
        for kind, captured in ((eventing.Kinds.cesr, payloads), (eventing.Kinds.json, payloads[-1:])):
            witness = hby.makeHab(name=f"witness-{kind}", transferable=False,
                                  version=kering.Vrsn_2_0, kind=kind)
            # witness-hk witnessing.py: the witness publishes its controller end role and URL,
            # which Poster.forward's introduction then carries as replies.
            stamp = helping.nowIso8601()
            witness.psr.parse(ims=bytearray(
                witness.makeEndRole(eid=witness.pre, role=kering.Roles.controller, stamp=stamp,
                                    version=kering.Vrsn_2_0, kind=eventing.Kinds.json)
                + witness.makeLocScheme(url="http://127.0.0.1:5631", scheme=kering.Schemes.http,
                                        stamp=stamp, version=kering.Vrsn_2_0, kind=eventing.Kinds.json)))
            fixture["witnesses"][kind.lower()] = dict(
                pre=witness.pre,
                envelopes=[capture(poster, witness, holder.pre, payload) for payload in captured])
    with open(out, "w") as f:
        json.dump(fixture, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1])
