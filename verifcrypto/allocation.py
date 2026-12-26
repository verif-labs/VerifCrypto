"""Public group allocation: bind the deterministic server selection to session receipts."""

import hashlib

from pydantic import BaseModel, ConfigDict, Field, model_validator

from verifcrypto.drand import BeaconSelection
from verifcrypto.session import (
    SessionReceipt,
    SessionRequest,
    canonical_bytes,
    verify_session_receipt,
)

GROUP_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$"
CONTEXT_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,94}$"


class AutomaticSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    group: str = Field(pattern=GROUP_PATTERN)
    context: str = Field(pattern=CONTEXT_PATTERN)


class Allocation(BaseModel):
    """The public, immutable VerifRand decision for a group of sessions."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    group: str = Field(pattern=GROUP_PATTERN)
    selection: BeaconSelection
    id: str = Field(pattern=r"^[0-9a-f]{64}$")

    @staticmethod
    def digest(group: str, selection: BeaconSelection) -> str:
        return hashlib.sha256(
            b"verifrand:allocation:v1\x00"
            + canonical_bytes({"group": group, "selection": selection.model_dump()})
        ).hexdigest()

    @classmethod
    def create(cls, group: str, selection: BeaconSelection):
        return cls(group=group, selection=selection, id=cls.digest(group, selection))

    @model_validator(mode="after")
    def check_id(self):
        if self.id != self.digest(self.group, self.selection):
            raise ValueError("Invalid allocation commitment")
        return self

    def request(self, base_context: str) -> SessionRequest:
        return SessionRequest(
            context=f"{base_context}:{self.id}",
            round=self.selection.round,
            chain_hash=self.selection.chain_hash,
        )


class AutomaticSessionReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    allocation: Allocation
    receipt: SessionReceipt


def verify_automatic_receipt(
    result: AutomaticSessionReceipt, request: AutomaticSessionRequest
) -> None:
    allocation, receipt = result.allocation, result.receipt
    if allocation.group != request.group:
        raise ValueError("Unexpected allocation group")
    if receipt.request != allocation.request(request.context):
        raise ValueError("Receipt does not bind allocation and session context")
    if receipt.committed_at_ms < allocation.selection.selected_at_ms:
        raise ValueError("Receipt predates deterministic beacon selection")
    verify_session_receipt(receipt)
