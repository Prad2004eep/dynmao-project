import copy
import json
from pathlib import Path

APP = Path("/app")


def load_json(name):
    return json.loads((APP / name).read_text())


def parse_version(version):
    main, _, pre = version.partition("-")
    parts = [int(p) for p in main.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return parts[0], parts[1], parts[2], pre


def version_key(version):
    major, minor, patch, pre = parse_version(version)
    pre_rank = 1 if pre == "" else 0
    return major, minor, patch, pre_rank, pre


def is_prerelease(version):
    return parse_version(version)[3] != ""


def cmp_version(left, right):
    left_key = version_key(left)
    right_key = version_key(right)
    return (left_key > right_key) - (left_key < right_key)


def bump_upper(version, kind):
    major, minor, patch, _ = parse_version(version)
    if kind == "caret":
        if major > 0:
            return f"{major + 1}.0.0"
        if minor > 0:
            return f"0.{minor + 1}.0"
        return f"0.0.{patch + 1}"
    if kind == "tilde":
        return f"{major}.{minor + 1}.0"
    raise ValueError(kind)


def split_range(expr):
    return [part.strip() for part in expr.replace(",", " ").split() if part.strip()]


def satisfies_one(version, expr):
    expr = expr.strip()
    if expr in ("", "*"):
        return True
    for token in split_range(expr):
        if token.startswith("^"):
            low = token[1:]
            if cmp_version(version, low) < 0 or cmp_version(version, bump_upper(low, "caret")) >= 0:
                return False
        elif token.startswith("~"):
            low = token[1:]
            if cmp_version(version, low) < 0 or cmp_version(version, bump_upper(low, "tilde")) >= 0:
                return False
        elif token.startswith(">="):
            if cmp_version(version, token[2:]) < 0:
                return False
        elif token.startswith("<="):
            if cmp_version(version, token[2:]) > 0:
                return False
        elif token.startswith(">"):
            if cmp_version(version, token[1:]) <= 0:
                return False
        elif token.startswith("<"):
            if cmp_version(version, token[1:]) >= 0:
                return False
        elif token.startswith("="):
            if cmp_version(version, token[1:]) != 0:
                return False
        else:
            if cmp_version(version, token) != 0:
                return False
    return True


def satisfies(version, expr):
    return any(satisfies_one(version, part) for part in expr.split("||"))


def engine_ok(engine_expr, workspace_node):
    probes = ["20.0.0", "20.5.0", "20.999.999"]
    return all(satisfies(probe, workspace_node) and satisfies(probe, engine_expr) for probe in probes)


def vulnerable(name, version, advisories):
    return any(
        advisory["package"] == name and satisfies(version, advisory["vulnerable"])
        for advisory in advisories
    )


def candidate_versions(name, constraints, index, advisories, node_range):
    versions = []
    for version, meta in index["packages"][name].items():
        if is_prerelease(version):
            continue
        if vulnerable(name, version, advisories):
            continue
        if not engine_ok(meta.get("engines", {}).get("node", "*"), node_range):
            continue
        if all(satisfies(version, constraint) for constraint in constraints):
            versions.append(version)
    return sorted(versions, key=version_key, reverse=True)


def direct_constraints(workspace):
    constraints = {}
    workspace_names = set(workspace["workspaces"])
    for spec in workspace["workspaces"].values():
        for field in ("dependencies", "devDependencies"):
            for name, rng in spec.get(field, {}).items():
                if name not in workspace_names:
                    constraints.setdefault(name, []).append(rng)
    return constraints


def solve_resolution(index, workspace, advisories, forced=None):
    forced = forced or {}
    node_range = workspace["node"]

    def search(selected, constraints):
        changed = True
        while changed:
            changed = False
            for name, version in list(selected.items()):
                meta = index["packages"][name][version]
                for field in ("dependencies", "peerDependencies"):
                    for dep, rng in meta.get(field, {}).items():
                        constraints.setdefault(dep, [])
                        if rng not in constraints[dep]:
                            constraints[dep].append(rng)
                            changed = True

        for name, version in selected.items():
            if not all(satisfies(version, rng) for rng in constraints.get(name, [])):
                return None

        unresolved = [name for name in constraints if name not in selected]
        if not unresolved:
            return selected

        def options(name):
            if name in forced:
                return [forced[name]] if forced[name] in candidate_versions(name, constraints[name], index, advisories, node_range) else []
            return candidate_versions(name, constraints[name], index, advisories, node_range)

        name = min(unresolved, key=lambda item: len(options(item)))
        for version in options(name):
            next_selected = dict(selected)
            next_selected[name] = version
            result = search(next_selected, copy.deepcopy(constraints))
            if result is not None:
                return result
        return None

    return search({}, copy.deepcopy(direct_constraints(workspace)))


def change_type(old, new):
    if old is None:
        return "added"
    if old == new:
        return "unchanged"
    old_major, old_minor, old_patch, _ = parse_version(old)
    new_major, new_minor, new_patch, _ = parse_version(new)
    if old_major != new_major:
        return "major"
    if old_minor != new_minor:
        return "minor"
    if old_patch != new_patch:
        return "patch"
    return "unchanged"


def blocked_versions(selected, index, workspace, advisories):
    blocked = []
    for name, selected_version in selected.items():
        for candidate in index["packages"][name]:
            if cmp_version(candidate, selected_version) <= 0:
                continue
            if solve_resolution(index, workspace, advisories, forced={name: candidate}) is None:
                reason = "candidate cannot satisfy the release dependency, peer, engine, advisory, and single-version constraints"
                if is_prerelease(candidate):
                    reason = "candidate is a prerelease, and the release policy excludes prerelease versions"
                elif vulnerable(name, candidate, advisories):
                    reason = "candidate is matched by a security advisory"
                elif not engine_ok(index["packages"][name][candidate].get("engines", {}).get("node", "*"), workspace["node"]):
                    reason = "candidate does not satisfy the workspace Node engine range"
                blocked.append({"package": name, "candidate": candidate, "reason": reason})
    return sorted(blocked, key=lambda item: (item["package"], version_key(item["candidate"])))


def resolved_advisories(old_lock, selected, advisories):
    resolved = []
    for advisory in advisories:
        old = old_lock["packages"].get(advisory["package"])
        new_version = selected.get(advisory["package"])
        if old and satisfies(old["version"], advisory["vulnerable"]):
            if new_version is None or not satisfies(new_version, advisory["vulnerable"]):
                resolved.append(advisory["id"])
    return sorted(resolved)


def selected_constraints(selected, index, workspace):
    constraints = {name: [] for name in selected}
    workspace_names = set(workspace["workspaces"])
    for workspace_name, spec in workspace["workspaces"].items():
        for field, kind in (("dependencies", "workspaceDependency"), ("devDependencies", "workspaceDevDependency")):
            for name, rng in spec.get(field, {}).items():
                if name not in workspace_names and name in constraints:
                    constraints[name].append({"source": workspace_name, "kind": kind, "range": rng})

    for source_name in sorted(selected):
        source_version = selected[source_name]
        meta = index["packages"][source_name][source_version]
        source = f"{source_name}@{source_version}"
        for dep, rng in meta.get("dependencies", {}).items():
            if dep in constraints:
                constraints[dep].append({"source": source, "kind": "dependency", "range": rng})
        for dep, rng in meta.get("peerDependencies", {}).items():
            if dep in constraints:
                constraints[dep].append({"source": source, "kind": "peerDependency", "range": rng})

    for name in constraints:
        constraints[name] = sorted(constraints[name], key=lambda item: (item["source"], item["kind"], item["range"]))
    return constraints


def rejection_categories(name, candidate, selected, index, workspace, advisories):
    categories = []
    if is_prerelease(candidate):
        categories.append("prerelease")
    if vulnerable(name, candidate, advisories):
        categories.append("advisory")
    if not engine_ok(index["packages"][name][candidate].get("engines", {}).get("node", "*"), workspace["node"]):
        categories.append("engine")
    if solve_resolution(index, workspace, advisories, forced={name: candidate}) is None:
        categories.append("globalConflict")
    return sorted(set(categories), key=["advisory", "engine", "globalConflict", "prerelease"].index)


def constraint_audit(selected, index, workspace, advisories):
    constraints = selected_constraints(selected, index, workspace)
    selected_items = [
        {
            "package": name,
            "version": selected[name],
            "constraints": constraints[name],
        }
        for name in sorted(selected)
    ]

    rejected = []
    for name, selected_version in selected.items():
        for candidate in index["packages"][name]:
            if cmp_version(candidate, selected_version) <= 0:
                continue
            categories = rejection_categories(name, candidate, selected, index, workspace, advisories)
            if categories:
                rejected.append({"package": name, "candidate": candidate, "categories": categories})

    return {
        "release": workspace["release"],
        "selected": selected_items,
        "rejectedNewer": sorted(rejected, key=lambda item: (item["package"], version_key(item["candidate"]))),
    }


def main():
    workspace = load_json("workspace.json")
    index = load_json("package-index.json")
    advisories = load_json("security-advisories.json")["advisories"]
    old_lock = load_json("current-lock.json")
    selected = solve_resolution(index, workspace, advisories)

    lock_packages = {}
    for name in sorted(selected):
        version = selected[name]
        meta = index["packages"][name][version]
        entry = {
            "version": version,
            "integrity": meta["integrity"],
            "dependencies": {
                dep: selected[dep]
                for dep in sorted(meta.get("dependencies", {}))
            },
        }
        if meta.get("peerDependencies"):
            entry["peerDependencies"] = {
                dep: selected[dep]
                for dep in sorted(meta["peerDependencies"])
            }
        lock_packages[name] = entry

    lock = {
        "lockfileVersion": 1,
        "generatedFor": "aurora-workspace",
        "node": workspace["node"],
        "packages": lock_packages,
    }
    (APP / "aurora.lock.json").write_text(json.dumps(lock, indent=2, sort_keys=False) + "\n")

    changes = []
    for name in sorted(selected):
        old_version = old_lock["packages"].get(name, {}).get("version")
        changes.append({
            "package": name,
            "from": old_version,
            "to": selected[name],
            "changeType": change_type(old_version, selected[name]),
        })

    plan = {
        "release": workspace["release"],
        "changes": changes,
        "blocked": blocked_versions(selected, index, workspace, advisories),
        "advisoriesResolved": resolved_advisories(old_lock, selected, advisories),
    }
    (APP / "release-plan.json").write_text(json.dumps(plan, indent=2, sort_keys=False) + "\n")
    (APP / "constraint-audit.json").write_text(
        json.dumps(constraint_audit(selected, index, workspace, advisories), indent=2, sort_keys=False) + "\n"
    )


if __name__ == "__main__":
    main()
