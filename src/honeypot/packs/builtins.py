from __future__ import annotations

from pathlib import Path

from honeypot.packs.contract import PackValidationError, ServicePack, load_pack

BUILTIN_PACKS_ROOT = Path(__file__).resolve().parent


def load_builtin_packs(root: Path = BUILTIN_PACKS_ROOT) -> dict[str, ServicePack]:
    """Load validated built-in packs from */pack.yaml under root."""
    packs: dict[str, ServicePack] = {}
    if not root.exists():
        return packs

    for pack_file in sorted(root.glob("*/pack.yaml")):
        pack = load_pack(pack_file)
        if pack.pack_id in packs:
            raise PackValidationError(f"duplicate pack id: {pack.pack_id}")
        packs[pack.pack_id] = pack
    return packs
