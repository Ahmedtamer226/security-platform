"""M04-01 scope guard: the strict target allowlist every outbound path must pass."""

from red_team.scope.config import (
    ALWAYS_DENIED_NETWORKS,
    ScopeConfig,
    is_hard_denied,
    load_scope_config,
)
from red_team.scope.correlation import (
    ATTACK_STAGE_HEADER,
    EXERCISE_RUN_ID_HEADER,
    AttackStage,
    CorrelationContext,
    CorrelationError,
)
from red_team.scope.errors import OutOfScopeError, ScopeConfigError, ScopeError
from red_team.scope.guard import PortRestrictedGuard, ScopeDecision, ScopeGuard, ScopeReason
from red_team.scope.pinned_backend import AsyncPinnedNetworkBackend, PinnedNetworkBackend
from red_team.scope.resolver import ResolutionError, Resolver, StaticResolver, SystemResolver
from red_team.scope.transport import (
    AsyncPinnedHTTPTransport,
    AsyncScopeGuardedTransport,
    PinnedHTTPTransport,
    ScopeGuardedTransport,
    build_async_scoped_client,
    build_scoped_client,
    require_replay_transport,
)

__all__ = [
    "ALWAYS_DENIED_NETWORKS",
    "ATTACK_STAGE_HEADER",
    "EXERCISE_RUN_ID_HEADER",
    "AsyncPinnedHTTPTransport",
    "AsyncPinnedNetworkBackend",
    "AsyncScopeGuardedTransport",
    "AttackStage",
    "CorrelationContext",
    "CorrelationError",
    "OutOfScopeError",
    "PinnedHTTPTransport",
    "PinnedNetworkBackend",
    "PortRestrictedGuard",
    "ResolutionError",
    "Resolver",
    "ScopeConfig",
    "ScopeConfigError",
    "ScopeDecision",
    "ScopeError",
    "ScopeGuard",
    "ScopeGuardedTransport",
    "ScopeReason",
    "StaticResolver",
    "SystemResolver",
    "build_async_scoped_client",
    "build_scoped_client",
    "is_hard_denied",
    "load_scope_config",
    "require_replay_transport",
]
