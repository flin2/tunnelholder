"""SSH command entry points, including handlers delivered by other modules."""

from importlib import import_module
from importlib.util import find_spec
from typing import TYPE_CHECKING

from .. import output
from .render import render_text

if TYPE_CHECKING:
    from ..cli import Context


def ssh_show(ctx: "Context") -> None:
    """Print the generated SSH configuration."""
    output.out(render_text(ctx.config, ctx.env).removesuffix("\n"))


_COMMAND_MODULES = {
    "ssh_install": "install",
    "ssh_remove": "install",
    "ssh_check": "check",
    "key_unlock": "keys",
    "key_lock": "keys",
    "key_status": "keys",
    "master_up": "masters",
    "master_down": "masters",
    "master_status": "masters",
}


def __getattr__(name: str):
    module = _COMMAND_MODULES.get(name)
    if module is not None:
        qualified = f"{__package__}.{module}"
        if find_spec(qualified) is not None:
            return getattr(import_module(qualified), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
