"""Attachable regulation packs for Pulpo (declarative data, no authority).

Each submodule is one country's pack as data: a manifest template,
a rules list in the normalized shape from the EU spec, the
prohibited-practice list, and the notice wording. Nothing here grants
anything — a pack only becomes loadable when Iron & Ember signs the
bundle it generates (``write_*_bundle``), and only becomes effective
when a deployment enables it through the governed lifecycle in
``pulpo.regulation_packs``.
"""

from .california import CA_PACK_ID, CA_PACK_VERSION, write_california_pack_bundle
from .eu_ai_act import EU_PACK_ID, EU_PACK_VERSION, write_eu_pack_bundle

__all__ = [
    "EU_PACK_ID",
    "EU_PACK_VERSION",
    "write_eu_pack_bundle",
    "CA_PACK_ID",
    "CA_PACK_VERSION",
    "write_california_pack_bundle",
]
