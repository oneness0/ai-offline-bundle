#!/usr/bin/env python3
"""Build offline Jenkins core plugins directory and trimmed private update-center payload.

Outputs:
  - <out-core-dir>/*.jpi               (exact required transitive closure of core roots)
  - <out-uc-www>/plugins/*.jpi         (all bundled plugins)
  - <out-uc-www>/update-center-unsigned.json  (trimmed & drift-proofed metadata ready for signing)
"""

import argparse
import base64
import datetime
import hashlib
import io
import json
import pathlib
import re
import shutil
import sys
import zipfile


def read_plugin_list(path: pathlib.Path) -> list[str]:
    items = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            items.append(line)
    # Preserve order while deduplicating
    return list(dict.fromkeys(items))


def parse_manifest(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    text = re.sub(r"\n ", "", text)
    manifest: dict[str, str] = {}
    for line in text.split("\n"):
        if ":" in line:
            key, val = line.split(":", 1)
            manifest[key.strip()] = val.strip()
    return manifest


def parse_dependencies(dep_str: str) -> list[dict]:
    deps: list[dict] = []
    if not dep_str:
        return deps
    for part in dep_str.split(","):
        part = part.strip()
        if not part:
            continue
        segs = [s.strip() for s in part.split(";")]
        optional = any(s.lower() == "resolution:=optional" for s in segs[1:])
        name_ver = segs[0].split(":", 1)
        name = name_ver[0].strip()
        version = name_ver[1].strip() if len(name_ver) > 1 else ""
        if not name:
            continue
        entry = {"name": name, "optional": optional}
        if version:
            entry["version"] = version
        deps.append(entry)
    return deps


def compute_hashes(data: bytes) -> dict[str, str]:
    return {
        "sha1": base64.b64encode(hashlib.sha1(data).digest()).decode("ascii"),
        "sha256": base64.b64encode(hashlib.sha256(data).digest()).decode("ascii"),
        "sha512": base64.b64encode(hashlib.sha512(data).digest()).decode("ascii"),
    }


def scan_bundled_plugins(plugins_dir: pathlib.Path) -> dict[str, dict]:
    bundled: dict[str, dict] = {}
    for jpi_path in sorted(plugins_dir.glob("*.jpi")):
        pid = jpi_path.stem
        if not re.fullmatch(r"[A-Za-z0-9_-]+", pid):
            raise ValueError(f"Unexpected plugin filename characters: {jpi_path.name}")
        raw = jpi_path.read_bytes()
        if not raw:
            raise ValueError(f"Empty plugin archive: {jpi_path}")
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            mf = parse_manifest(zf.read("META-INF/MANIFEST.MF"))
        version = mf.get("Plugin-Version", "")
        if not version:
            raise ValueError(f"Missing Plugin-Version in {jpi_path.name}")
        bundled[pid] = {
            "path": jpi_path,
            "name": pid,
            "shortName": mf.get("Short-Name", pid),
            "title": mf.get("Long-Name", pid),
            "version": version,
            "requiredCore": mf.get("Jenkins-Version", ""),
            "dependencies": parse_dependencies(mf.get("Plugin-Dependencies", "")),
            "size": len(raw),
            **compute_hashes(raw),
        }
    if not bundled:
        raise ValueError(f"No .jpi files found in {plugins_dir}")
    return bundled


def compute_required_closure(roots: list[str], bundled: dict[str, dict]) -> list[str]:
    missing_roots = [r for r in roots if r not in bundled]
    if missing_roots:
        raise AssertionError(f"Missing core root plugins in bundle: {missing_roots}")
    visited: set[str] = set()
    queue = list(roots)
    while queue:
        cur = queue.pop(0)
        if cur in visited:
            continue
        if cur not in bundled:
            raise AssertionError(f"Missing required dependency '{cur}' in bundle")
        visited.add(cur)
        for dep in bundled[cur]["dependencies"]:
            if not dep["optional"] and dep["name"] not in visited:
                queue.append(dep["name"])
    return sorted(visited)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plugins-dir", required=True, type=pathlib.Path)
    parser.add_argument("--core-list", required=True, type=pathlib.Path)
    parser.add_argument("--full-list", required=True, type=pathlib.Path)
    parser.add_argument("--upstream-uc", required=True, type=pathlib.Path)
    parser.add_argument("--core-version", required=True)
    parser.add_argument("--uc-base-url", required=True)
    parser.add_argument("--out-core-dir", required=True, type=pathlib.Path)
    parser.add_argument("--out-uc-www", required=True, type=pathlib.Path)
    parser.add_argument("--out-unsigned-json", required=True, type=pathlib.Path)
    args = parser.parse_args()

    uc_base_url = args.uc_base_url.rstrip("/")
    core_roots = read_plugin_list(args.core_list)
    full_roots = read_plugin_list(args.full_list)
    print(f"Loaded {len(core_roots)} core roots and {len(full_roots)} full roots.")

    bundled = scan_bundled_plugins(args.plugins_dir)
    bundled_ids = set(bundled.keys())
    print(f"Scanned {len(bundled_ids)} bundled .jpi plugins from {args.plugins_dir}.")

    missing_full = [p for p in full_roots if p not in bundled_ids]
    assert not missing_full, f"Full list plugins missing from bundle: {missing_full}"

    # Verify required closure across ALL bundled plugins
    missing_req = []
    for pid, meta in sorted(bundled.items()):
        for dep in meta["dependencies"]:
            if not dep["optional"] and dep["name"] not in bundled_ids:
                missing_req.append((pid, dep["name"], dep.get("version", "")))
    assert not missing_req, f"Unresolved required dependencies in full bundle: {missing_req}"

    # Compute core closure
    core_ids = compute_required_closure(core_roots, bundled)
    core_bytes = sum(bundled[pid]["size"] for pid in core_ids)
    print(f"Core closure: {len(core_ids)} plugins, {core_bytes / 1048576:.2f} MiB.")

    # Copy core .jpi files
    if args.out_core_dir.exists():
        shutil.rmtree(args.out_core_dir)
    args.out_core_dir.mkdir(parents=True, exist_ok=True)
    for pid in core_ids:
        shutil.copy2(bundled[pid]["path"], args.out_core_dir / f"{pid}.jpi")

    # Copy all bundled .jpi files into uc www/plugins
    uc_plugins_dir = args.out_uc_www / "plugins"
    if uc_plugins_dir.exists():
        shutil.rmtree(uc_plugins_dir)
    uc_plugins_dir.mkdir(parents=True, exist_ok=True)
    for pid in sorted(bundled_ids):
        shutil.copy2(bundled[pid]["path"], uc_plugins_dir / f"{pid}.jpi")

    # Load upstream update-center.actual.json (strip JSONP wrapper if present)
    raw_uc = args.upstream_uc.read_text(encoding="utf-8").strip()
    if raw_uc.startswith("updateCenter.post(") and raw_uc.endswith(");"):
        raw_uc = raw_uc[len("updateCenter.post("):-2]
    upstream = json.loads(raw_uc)
    upstream_plugins = upstream.get("plugins") or {}

    # Build trimmed core block pointing nowhere external
    orig_core = upstream.get("core") or {}
    core_block = {
        "name": "core",
        "version": args.core_version,
        "url": f"{uc_base_url}/core-disabled/jenkins.war",
    }
    if orig_core.get("version") == args.core_version:
        for k in ("buildDate", "sha1", "sha256", "size"):
            if k in orig_core:
                core_block[k] = orig_core[k]

    # Build trimmed plugins dictionary strictly limited to bundled_ids
    trimmed_plugins: dict[str, dict] = {}
    drift_count = 0
    absent_count = 0
    for pid in sorted(bundled_ids):
        meta = bundled[pid]
        base = dict(upstream_plugins.get(pid) or {})
        if not base:
            absent_count += 1
            print(f"[INFO] Plugin '{pid}' absent from upstream UC; synthesizing minimal entry.")
            base = {
                "name": pid,
                "title": meta["title"],
                "excerpt": "",
                "wiki": "",
            }
        else:
            up_ver = str(base.get("version", ""))
            if up_ver != meta["version"]:
                drift_count += 1
                print(
                    f"[WARN] Version drift for '{pid}': upstream={up_ver!r} vs bundled={meta['version']!r}; "
                    f"using bundled .jpi manifest and hashes."
                )
                for stale_key in ("previousVersion", "previousTimestamp", "gav"):
                    base.pop(stale_key, None)

        base["name"] = pid
        base["version"] = meta["version"]
        base["url"] = f"{uc_base_url}/plugins/{pid}.jpi"
        base["size"] = meta["size"]
        base["sha1"] = meta["sha1"]
        base["sha256"] = meta["sha256"]
        base["sha512"] = meta["sha512"]
        base["dependencies"] = meta["dependencies"]
        if meta["requiredCore"]:
            base["requiredCore"] = meta["requiredCore"]
        if not base.get("title"):
            base["title"] = meta["title"]
        trimmed_plugins[pid] = base

    # Trim warnings & deprecations strictly to whitelisted bundled plugin IDs
    raw_warnings = upstream.get("warnings") or []
    trimmed_warnings = [w for w in raw_warnings if w.get("name") in bundled_ids]

    raw_deprecations = upstream.get("deprecations") or {}
    trimmed_deprecations = {k: v for k, v in raw_deprecations.items() if k in bundled_ids}

    now_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out_uc = {
        "connectionCheckUrl": f"{uc_base_url}/healthz",
        "core": core_block,
        "deprecations": trimmed_deprecations,
        "generationTimestamp": upstream.get("generationTimestamp") or now_ts,
        "id": upstream.get("id") or "default",
        "plugins": trimmed_plugins,
        "updateCenterVersion": str(upstream.get("updateCenterVersion") or "1"),
        "warnings": trimmed_warnings,
    }

    # Strict whitelist & integrity assertions
    assert set(out_uc["plugins"].keys()) == bundled_ids, "Whitelist mismatch!"
    assert out_uc["connectionCheckUrl"] == f"{uc_base_url}/healthz"
    assert out_uc["core"]["version"] == args.core_version
    assert out_uc["core"]["url"].startswith(f"{uc_base_url}/")
    for pid, pdata in out_uc["plugins"].items():
        assert pdata["url"] == f"{uc_base_url}/plugins/{pid}.jpi", f"Bad URL for {pid}: {pdata['url']}"
        for dep in pdata["dependencies"]:
            if not dep["optional"]:
                assert dep["name"] in out_uc["plugins"], (
                    f"Plugin {pid} requires {dep['name']} which is not in UC whitelist!"
                )
    for w in out_uc["warnings"]:
        assert w.get("name") in bundled_ids
    for k in out_uc["deprecations"]:
        assert k in bundled_ids
    assert "signature" not in out_uc

    args.out_unsigned_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_unsigned_json.write_text(
        json.dumps(out_uc, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )
    print(
        f"Wrote {args.out_unsigned_json} "
        f"(plugins={len(trimmed_plugins)}, warnings={len(trimmed_warnings)}, "
        f"deprecations={len(trimmed_deprecations)}, drifts={drift_count}, synthesized={absent_count})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
