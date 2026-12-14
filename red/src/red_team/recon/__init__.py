"""M02-01 GRC-driven target prioritisation and recon -> Attack Surface Map.

* :mod:`red_team.recon.targets`: API-01 asset profiles -> scope-checked, ranked plan.
* :mod:`red_team.recon.crawler`: same-origin, GET-only crawl of one in-scope target
  through the scope-guarded client (``crawl``), with static extraction from the
  scripts it fetches (:mod:`red_team.recon.js`, ``js``).
* :mod:`red_team.recon.openapi` and :mod:`red_team.recon.har`: import of local
  OpenAPI 3.x documents (``openapi``) and HAR 1.2 captures (``har``).
* :mod:`red_team.recon.surface`: deterministic merge of every source into one
  validated Attack Surface Map; :mod:`red_team.recon.session` fills ``session``.
"""

from red_team.recon.crawler import (
    Crawler,
    CrawlLimits,
    CrawlResult,
    FoundCookie,
    FoundForm,
    add_crawl_result,
    build_attack_surface_map,
)
from red_team.recon.discovery import (
    SOURCE_PRECEDENCE,
    Diagnostic,
    DiscoveredCookie,
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredParam,
    ReconInputError,
    SessionEvidence,
)
from red_team.recon.har import HarImport, import_har, load_har
from red_team.recon.js import extract_js_endpoints
from red_team.recon.openapi import OpenApiImport, import_openapi, load_openapi
from red_team.recon.session import detect_session
from red_team.recon.surface import (
    EndpointProvenance,
    ParamConflict,
    SurfaceBuilder,
    SurfaceReport,
)
from red_team.recon.targets import (
    AssetProfile,
    RankedTarget,
    SkippedAsset,
    TargetPlan,
    TargetSkipReason,
    load_asset_profiles,
    parse_asset_profiles,
    rank_targets,
)

__all__ = [
    "SOURCE_PRECEDENCE",
    "AssetProfile",
    "CrawlLimits",
    "CrawlResult",
    "Crawler",
    "Diagnostic",
    "DiscoveredCookie",
    "DiscoveredEndpoint",
    "DiscoveredForm",
    "DiscoveredParam",
    "EndpointProvenance",
    "FoundCookie",
    "FoundForm",
    "HarImport",
    "OpenApiImport",
    "ParamConflict",
    "RankedTarget",
    "ReconInputError",
    "SessionEvidence",
    "SkippedAsset",
    "SurfaceBuilder",
    "SurfaceReport",
    "TargetPlan",
    "TargetSkipReason",
    "add_crawl_result",
    "build_attack_surface_map",
    "detect_session",
    "extract_js_endpoints",
    "import_har",
    "import_openapi",
    "load_asset_profiles",
    "load_har",
    "load_openapi",
    "parse_asset_profiles",
    "rank_targets",
]
