"""Adapt the shared, fail-closed Route A instruction policy for zeta's CFG walker.

This deliberately selects the plain-pointer ABI contract. Authentication is
not preserved; pointer representation must be plain throughout the process.
PACGA requires an explicitly selected, separately bound software ABI. Hint-space instructions retain their
original encoding, so they require no patch and are omitted from edits.
The pinned upstream source and license are recorded in route-a-sources.json.
"""
from arm64_lowering.instructions import PAUTH_LR_AUTH_FORMS, lower as _lower
from arm64_lowering import pacga
import numpy as np

PAC_MASKS = ((0xffff0000, 0xdac10000), (0xffe0fc00, 0x9ac03000), (0xfffff81f, 0xd61f081f),
             (0xfffff81f, 0xd63f081f), (0xfffff800, 0xd71f0800), (0xfffff800, 0xd73f0800),
             (0xfffffbff, 0xd65f0bff), (0xfffffbff, 0xd69f0bff), (0xff200400, 0xf8200400))


def candidate_indices(words, *, pacga_policy="reject"):
    """Vectorized non-hint PAuth class census, including rejected encodings."""
    pacga.policy(pacga_policy)
    hit = np.zeros(words.shape, dtype=bool)
    masks = PAC_MASKS + (((pacga.SVC_MASK, pacga.SVC_WORD),) if pacga_policy == pacga.ABI else ())
    for mask, value in masks:
        match = (words & np.uint32(mask)) == np.uint32(value)
        if value == 0xdac10000:
            match &= ((words >> np.uint32(10)) & np.uint32(0x3f)) <= np.uint32(0x11)
        hit |= match
    # No broad extension-class mask: these two encodings fix every operand.
    for word in PAUTH_LR_AUTH_FORMS:
        hit |= words == np.uint32(word)
    return np.nonzero(hit)[0]


def lower(word, *, pacga_policy="reject"):
    """Return (lowercase mnemonic, replacement), None, or raise ValueError."""
    pacga.policy(pacga_policy)
    if pacga_policy == pacga.ABI and pacga.is_svc(word):
        raise ValueError("source instruction collides with the PACGA SVC ABI namespace")
    result = _lower(word, plain_pointers=True, pacga_policy=pacga_policy)
    if result is None or result[1] == word:
        return None
    mnemonic, replacement = result
    return mnemonic.lower(), replacement
