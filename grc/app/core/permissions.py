"""Role-based access control: which role may do what.

Service roles come from X-Service-Token (machine callers). Human roles come from a
logged-in session. Holding a service token is never equivalent to being a human CISO:
`approvals:decide` exists only on the human `ciso` role.

The admin role deliberately does NOT get `approvals:decide` (separation of duties: the
person who configures the system should not also sign off risk).
"""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    RED_SERVICE = "red_service"
    BLUE_SERVICE = "blue_service"
    ADMIN_SERVICE = "admin_service"
    RED_OPERATOR = "red_operator"
    SOC_ANALYST = "soc_analyst"
    CISO = "ciso"
    ADMIN = "admin"


HUMAN_ROLES = frozenset({Role.RED_OPERATOR, Role.SOC_ANALYST, Role.CISO, Role.ADMIN})


class Perm(StrEnum):
    ASSET_PROFILE_READ = "assets:profile_read"  # API-01
    ASSET_READ = "assets:read"
    ASSET_WRITE = "assets:write"
    EXERCISE_READ = "exercises:read"
    EXERCISE_WRITE = "exercises:write"
    FINDING_CREATE = "findings:create"  # API-03
    FINDING_READ = "findings:read"  # API-03R
    INCIDENT_CREATE = "incidents:create"  # API-04
    INCIDENT_READ = "incidents:read"
    RISK_READ = "risks:read"
    RISK_WRITE = "risks:write"  # owner, existing controls, status
    AUDIT_READ = "audit:read"
    USER_MANAGE = "users:manage"
    APPROVAL_DECIDE = "approvals:decide"  # human CISO only
    REGULATION_READ = "regulations:read"  # chatbot, documents, chunks
    REGULATION_UPLOAD = "regulations:upload"  # add a framework (SRS persona: CISO)
    REGULATION_MANAGE = "regulations:manage"  # delete / reindex documents
    POLICY_READ = "policies:read"
    POLICY_WRITE = "policies:write"  # generate, edit, submit (not approve)
    AI_GOV_READ = "ai_models:read"
    AI_GOV_WRITE = "ai_models:write"  # register / edit (not approve)
    # Phase 4: compliance mapping
    COMPLIANCE_READ = "compliance:read"
    COMPLIANCE_WRITE = "compliance:write"  # requirements, status, propose mappings
    COMPLIANCE_REVIEW = "compliance:review"  # approve/reject mappings (not your own)
    # Phase 5: treatment and approvals
    TREATMENT_READ = "treatments:read"
    TREATMENT_WRITE = "treatments:write"  # plans, optimizer, submit acceptance
    APPROVAL_READ = "approvals:read"  # see the approval queue
    # Phase 6: business continuity
    BCM_READ = "bcm:read"
    BCM_WRITE = "bcm:write"  # BIA, SLA, DR recommendation
    CSIRT_READ = "csirt:read"
    CSIRT_MANAGE = "csirt:manage"  # members, assignments
    CSIRT_RESPOND = "csirt:respond"  # update own response status
    BREACH_READ = "breaches:read"
    BREACH_WRITE = "breaches:write"  # record breach, mark notified (never auto-submitted)
    AAR_READ = "aar:read"
    AAR_WRITE = "aar:write"  # generate, edit lessons, submit for sign-off


ROLE_PERMISSIONS: dict[Role, frozenset[Perm]] = {
    # Frozen in Shared Technical Standards §7.
    Role.RED_SERVICE: frozenset({Perm.ASSET_PROFILE_READ, Perm.EXERCISE_READ, Perm.FINDING_CREATE}),
    Role.BLUE_SERVICE: frozenset(
        {Perm.ASSET_PROFILE_READ, Perm.EXERCISE_READ, Perm.FINDING_READ, Perm.INCIDENT_CREATE}
    ),
    Role.ADMIN_SERVICE: frozenset(
        {Perm.ASSET_PROFILE_READ, Perm.EXERCISE_READ, Perm.EXERCISE_WRITE}
    ),
    # Human workspaces (SRS M01-06).
    Role.RED_OPERATOR: frozenset(
        {
            Perm.ASSET_PROFILE_READ,
            Perm.ASSET_READ,
            Perm.EXERCISE_READ,
            Perm.FINDING_READ,
            Perm.REGULATION_READ,
            Perm.AI_GOV_READ,
            Perm.COMPLIANCE_READ,
            Perm.AAR_READ,
        }
    ),
    Role.SOC_ANALYST: frozenset(
        {
            Perm.ASSET_PROFILE_READ,
            Perm.ASSET_READ,
            Perm.EXERCISE_READ,
            Perm.FINDING_READ,
            Perm.INCIDENT_READ,
            Perm.RISK_READ,
            Perm.REGULATION_READ,
            Perm.POLICY_READ,
            Perm.AI_GOV_READ,
            Perm.COMPLIANCE_READ,
            Perm.TREATMENT_READ,
            Perm.BCM_READ,
            Perm.CSIRT_READ,
            Perm.CSIRT_RESPOND,
            Perm.BREACH_READ,
            Perm.BREACH_WRITE,
            Perm.AAR_READ,
            Perm.AAR_WRITE,
        }
    ),
    Role.CISO: frozenset(
        {
            Perm.ASSET_PROFILE_READ,
            Perm.ASSET_READ,
            Perm.EXERCISE_READ,
            Perm.FINDING_READ,
            Perm.INCIDENT_READ,
            Perm.RISK_READ,
            Perm.AUDIT_READ,
            Perm.APPROVAL_DECIDE,
            Perm.RISK_WRITE,
            Perm.REGULATION_READ,
            Perm.REGULATION_UPLOAD,
            Perm.POLICY_READ,
            Perm.POLICY_WRITE,
            Perm.AI_GOV_READ,
            Perm.COMPLIANCE_READ,
            Perm.COMPLIANCE_WRITE,
            Perm.COMPLIANCE_REVIEW,
            Perm.TREATMENT_READ,
            Perm.TREATMENT_WRITE,
            Perm.APPROVAL_READ,
            Perm.BCM_READ,
            Perm.BCM_WRITE,
            Perm.CSIRT_READ,
            Perm.CSIRT_MANAGE,
            Perm.CSIRT_RESPOND,
            Perm.BREACH_READ,
            Perm.BREACH_WRITE,
            Perm.AAR_READ,
            Perm.AAR_WRITE,
        }
    ),
    Role.ADMIN: frozenset(
        set(Perm) - {Perm.APPROVAL_DECIDE, Perm.FINDING_CREATE, Perm.INCIDENT_CREATE}
    ),
}


def has_permission(role: Role, perm: Perm) -> bool:
    return perm in ROLE_PERMISSIONS.get(role, frozenset())
