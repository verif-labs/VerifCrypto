import pytest

from verifcrypto.drand import Beacon


@pytest.fixture
def beacon():
    # Historical Quicknet round 1, retrieved from api.drand.sh.
    return Beacon(
        round=1,
        randomness="1466a6cd24e327188770752f6134001c64d6efcc590ccc26b721611ad96f165a",
        signature=(
            "b55e7cb2d5c613ee0b2e28d6750aabbb78c39dcc96bd9d38c2c2e12198df95571"
            "de8e8e402a0cc48871c7089a2b3af4b"
        ),
    )
