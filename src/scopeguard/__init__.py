"""bounty-scope-guard: offline, deny-wins scope checking for bug bounty targets."""

from .scope import Rule, Scope, ScopeSyntaxError, parse_scope, parse_scope_file
from .targets import Target, TargetError, parse_target
from .lint import Issue, lint_scope

__all__ = [
    "Issue",
    "Rule",
    "Scope",
    "ScopeSyntaxError",
    "Target",
    "TargetError",
    "lint_scope",
    "parse_scope",
    "parse_scope_file",
    "parse_target",
]
__version__ = "0.1.0"
