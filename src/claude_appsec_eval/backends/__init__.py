from claude_appsec_eval.backends.anthropic_backend import AnthropicReviewer
from claude_appsec_eval.backends.base import Reviewer
from claude_appsec_eval.backends.baseline import BaselineReviewer

BACKENDS = {
    "baseline": BaselineReviewer,
    "anthropic": AnthropicReviewer,
}


def get_reviewer(name: str) -> Reviewer:
    try:
        factory = BACKENDS[name]
    except KeyError as exc:
        known = ", ".join(sorted(BACKENDS))
        raise ValueError(f"unknown backend {name!r}; choose one of: {known}") from exc
    return factory()


__all__ = ["AnthropicReviewer", "BACKENDS", "BaselineReviewer", "Reviewer", "get_reviewer"]
