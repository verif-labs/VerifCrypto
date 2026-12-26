import pytest

from verifcrypto import vrf
from verifcrypto.allocation import (
    Allocation,
    AutomaticSessionReceipt,
    AutomaticSessionRequest,
    verify_automatic_receipt,
)
from verifcrypto.drand import GENESIS_MS, select_beacon
from verifcrypto.session import SessionReceipt, session_commitment


def test_allocation_is_bound_to_session_receipt():
    request = AutomaticSessionRequest(group="game:opening", context="game:die:1")
    allocation = Allocation.create(request.group, select_beacon(GENESIS_MS - 1000))
    _, key = vrf.generate_keypair()
    upstream = allocation.request(request.context)
    receipt = SessionReceipt(
        id=session_commitment(upstream, key.hex()),
        index=1,
        request=upstream,
        public_key=key.hex(),
        chain_hash=upstream.chain_hash,
        committed_at_ms=GENESIS_MS - 900,
        scheduled_at_ms=GENESIS_MS,
    )
    result = AutomaticSessionReceipt(allocation=allocation, receipt=receipt)
    verify_automatic_receipt(result, request)
    with pytest.raises(ValueError, match="group"):
        verify_automatic_receipt(result, request.model_copy(update={"group": "game:other"}))
    with pytest.raises(ValueError, match="bind"):
        verify_automatic_receipt(result, request.model_copy(update={"context": "game:die:2"}))
    with pytest.raises(ValueError, match="commitment"):
        Allocation.model_validate(allocation.model_dump() | {"group": "game:other"})
    with pytest.raises(ValueError, match="first eligible"):
        Allocation.model_validate(
            allocation.model_dump()
            | {"selection": allocation.selection.model_dump() | {"round": 2}}
        )
