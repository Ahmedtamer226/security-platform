"""Regenerate the shared contract models (STD s.10). DRAFT pending three-member approval.

Usage, from any directory, with the pinned generator installed:

    python shared/contracts/models/generate.py            # write the modules
    python shared/contracts/models/generate.py --check    # CI: fail if they would change

Three generator runs, so that no two schemas in one run share an inline class
name (datamodel-code-generator 0.111.0 renames only the first class of a given
name, and its schema-location keys do not reach inline schemas):

1. ``attack_surface_map.schema.json`` alone;
2. ``poc_replay.schema.json`` alone;
3. ``poc_replay`` and ``finding`` together (Finding ``$ref``s the PoC root, which
   ``--external-ref-mapping`` cannot map); only ``finding_schema.py`` is kept. The
   PoC ``$defs`` classes it imports get the same names as in run 2.

Afterwards every module must contain exactly the expected classes, and the
``Assertion.value`` type override must be in place; any drift fails the run.
"""

from __future__ import annotations

import argparse
import ast
import importlib.metadata
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCHEMAS = HERE.parent / "schemas"
PACKAGE = HERE / "platform_contracts"
CONFIG = json.loads((HERE / "generation.json").read_text(encoding="utf-8"))
MODULES = ("attack_surface_map_schema", "poc_replay_schema", "finding_schema")


def _codegen(
    input_path: Path, output: Path, names: dict[str, str], *, overrides: bool = True
) -> None:
    cmd = [
        sys.executable,
        "-m",
        "datamodel_code_generator",
        "--input",
        str(input_path),
        "--output",
        str(output),
        *CONFIG["options"],
        "--model-name-map",
        json.dumps(names),
    ]
    if overrides:  # only runs that contain the PoC schema have Assertion
        cmd += ["--type-overrides", json.dumps(CONFIG["type_overrides"])]
    # Fixed argv: this interpreter, the pinned generator module and options from this folder.
    run = subprocess.run(  # noqa: S603
        cmd, check=False, capture_output=True, text=True, encoding="utf-8"
    )
    if run.returncode != 0:
        sys.exit(f"datamodel-codegen failed for {input_path.name}:\n{run.stderr}")
    if "unmatched" in run.stderr.lower():
        sys.exit(f"a --type-overrides key matched no field ({input_path.name}):\n{run.stderr}")


def _generate(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    poc_names = CONFIG["poc_names"]
    _codegen(
        SCHEMAS / "attack_surface_map.schema.json",
        out / "attack_surface_map_schema.py",
        CONFIG["asm_names"],
        overrides=False,
    )
    _codegen(
        SCHEMAS / "poc_replay.schema.json",
        out / "poc_replay_schema.py",
        poc_names | CONFIG["poc_only_names"],
    )
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = Path(tmp, "in"), Path(tmp, "out")
        src.mkdir()
        for name in ("poc_replay.schema.json", "finding.schema.json"):
            shutil.copyfile(SCHEMAS / name, src / name)
        _codegen(src, dst, poc_names | CONFIG["finding_names"])
        shutil.copyfile(dst / "finding_schema.py", out / "finding_schema.py")


def _verify(out: Path) -> None:
    for module, expected in CONFIG["expected_classes"].items():
        tree = ast.parse((out / f"{module}.py").read_text(encoding="utf-8"))
        found = [
            n.name for n in tree.body if isinstance(n, ast.ClassDef) and not n.name.startswith("_")
        ]
        if found != expected:
            sys.exit(f"{module}: classes {found} differ from expected {expected}")
    poc = (out / "poc_replay_schema.py").read_text(encoding="utf-8")
    if "value: StrictBool | StrictInt | StrictFloat | StrictStr" not in poc:
        sys.exit("poc_replay_schema: the Assertion.value type override is missing")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if regeneration differs")
    parser.add_argument("--output", type=Path, default=PACKAGE, help=argparse.SUPPRESS)
    args = parser.parse_args()

    version = importlib.metadata.version("datamodel-code-generator")
    if version != CONFIG["generator_version"]:
        sys.exit(f"datamodel-code-generator {version} found; {CONFIG['generator_version']} pinned")

    with tempfile.TemporaryDirectory() as tmp:
        fresh = Path(tmp)
        _generate(fresh)
        _verify(fresh)
        if args.check:
            stale = [
                m
                for m in MODULES
                if not (args.output / f"{m}.py").exists()
                or (args.output / f"{m}.py").read_bytes() != (fresh / f"{m}.py").read_bytes()
            ]
            if stale:
                sys.exit(f"generated models are out of date: {', '.join(stale)}")
            print("generated models are up to date")
            return
        args.output.mkdir(parents=True, exist_ok=True)
        for m in MODULES:
            shutil.copyfile(fresh / f"{m}.py", args.output / f"{m}.py")
        print(f"wrote {', '.join(MODULES)} to {args.output}")


if __name__ == "__main__":
    main()
