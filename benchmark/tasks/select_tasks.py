#!/usr/bin/env python3
"""Deterministic source cohort; selection does not assert runtime qualification."""
import argparse
from collections import Counter, defaultdict
import copy
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
COUNTS = {"swe-bench-verified": 45, "terminal-bench": 45, "swe-marathon": 5, "frontier-swe": 5}
DEEP = {"swe-bench-verified": 8, "terminal-bench": 8, "swe-marathon": 2, "frontier-swe": 2}
SEED = "agentsfs-standard-20261011-v1"
HISTORICAL_PILOTS = ("terminal-bench:log-summary-date-ranges", "terminal-bench:cancel-async-tasks", "terminal-bench:large-scale-text-editing")

PILOTS = ("terminal-bench:cancel-async-tasks", "terminal-bench:build-cython-ext", "terminal-bench:sqlite-with-gcov")
SUPPORT = ("terminal-bench:fix-git", "terminal-bench:sqlite-with-gcov")
# Reviewed public-instruction decisions; changes require a new dated policy.
CODING_DECISIONS_SHA256 = "b1f4d71f519df22d31c6f1c3f524c0da01a2df9805a253cb926bf2efe73e8dbe"

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def ranking(seed, value):
    return hashlib.sha256((seed + "\0" + value).encode()).hexdigest()

def primary(task):
    return task["repository"] if task["suite"] == "swe-bench-verified" else task["category"]

def stratified(tasks, count, seed, reserved=()):
    lookup = {task["identity"]: task for task in tasks}
    if len(lookup) != len(tasks):
        raise ValueError("duplicate suite-qualified identity")
    if any(identity not in lookup for identity in reserved) or len(reserved) > count:
        raise ValueError("reserved pilot is not in the eligible population")
    selected = [lookup[identity] for identity in reserved]
    used = set(reserved)
    groups = defaultdict(list)
    for task in tasks:
        groups[primary(task)].append(task)
    order = sorted(groups, key=lambda group: ranking(seed, group))
    while len(selected) < count:
        progressed = False
        for group in order:
            options = [task for task in groups[group] if task["identity"] not in used]
            if not options:
                continue
            observed = Counter(task["difficulty"] for task in selected if primary(task) == group)
            task = min(options, key=lambda item: (observed[item["difficulty"]], ranking(seed, item["identity"])))
            selected.append(task)
            used.add(task["identity"])
            progressed = True
            if len(selected) == count:
                break
        if not progressed:
            raise ValueError("eligible population is smaller than requested count")
    return selected

def duplicate_groups(tasks, field):
    groups = defaultdict(list)
    for task in tasks:
        groups[task[field]].append(task["identity"])
    return [{"key": key, "identities": identities} for key, identities in sorted(groups.items()) if len(identities) > 1]

def revise_preformal_cohort(selection, catalog, policy, historical_bytes):
    """Apply only the dated, authorized two-task feasibility correction."""
    if (hashlib.sha256(historical_bytes).hexdigest() != policy.get("previous_selection_sha256")
            or json.loads(historical_bytes) != selection):
        raise ValueError("historical selection bytes or initial deterministic selection differ")
    replacements = policy.get("replacements", [])
    if (policy.get("schema_version") != 1 or policy.get("id") != "pre-formal-feasibility-20261019"
            or policy.get("phase") != "pre-formal-resource-and-credential-feasibility"
            or not policy.get("authorization") or not policy.get("evidence")
            or policy.get("uses_solution_or_test_body_or_model_scores") is not False
            or len(replacements) != 2):
        raise ValueError("dated feasibility revision scope/provenance differs")
    rows = {task["identity"]: task for task in catalog["tasks"]}
    revised = copy.deepcopy(selection)
    suites = set()
    for change in replacements:
        old, new = change["from"], change["to"]
        if (old not in rows or new not in rows or not change.get("reason")
                or rows[old]["suite"] != rows[new]["suite"]
                or not rows[old]["selection_eligible"] or not rows[new]["selection_eligible"]
                or new in revised["task_identities"]):
            raise ValueError("feasibility replacement must be eligible, new and in the same suite")
        suites.add(rows[old]["suite"])
        for field in ("task_identities", "deep_subset_identities"):
            if revised[field].count(old) != 1:
                raise ValueError("feasibility replacement must occur exactly once in full/deep selection")
            revised[field][revised[field].index(old)] = new
    if suites != {"swe-marathon", "frontier-swe"}:
        raise ValueError("feasibility revision must replace one Marathon and one Frontier task")
    selected = [rows[identity] for identity in revised["task_identities"]]
    if (len(set(revised["task_identities"])) != 100 or len(set(revised["deep_subset_identities"])) != 20
            or not set(revised["deep_subset_identities"]) <= set(revised["task_identities"])):
        raise ValueError("feasibility selection uniqueness/deep membership differs")
    for suite, count in COUNTS.items():
        cohort = [task for task in selected if task["suite"] == suite]
        if len(cohort) != count or sum(rows[identity]["suite"] == suite for identity in revised["deep_subset_identities"]) != DEEP[suite]:
            raise ValueError("feasibility revision changes suite counts")
        revised["coverage"][suite] = {
            "selected": len(cohort),
            "eligible_population": sum(task["suite"] == suite and task["selection_eligible"] for task in catalog["tasks"]),
            "repository_or_category": dict(sorted(Counter(primary(task) for task in cohort).items())),
            "difficulty": dict(sorted(Counter(task["difficulty"] for task in cohort).items())),
            "build_character_hint": dict(sorted(Counter(task["build_character_hint"] for task in cohort).items()))}
    for field, output in (("canonical_lineage", "known_lineage_duplicates"), ("instruction_sha256", "exact_instruction_duplicates")):
        duplicates = duplicate_groups(selected, field)
        if duplicates:
            raise ValueError("revised selection has duplicate lineage or original instruction")
        revised["canonical_dedup"][output] = duplicates
    revised["canonical_dedup"]["image_digest_resolution_pending"] = [task["identity"] for task in selected if task["image_digest"] is None]
    revised["selection_policy"]["feasibility_revision"] = copy.deepcopy(policy)
    return revised


def revise_coding_cohort(selection, catalog, policy, historical_bytes):
    """Replace only TB using the complete reviewed, source-bound coding rubric."""
    if (hashlib.sha256(historical_bytes).hexdigest() != policy.get("previous_selection_sha256")
            or json.loads(historical_bytes) != selection):
        raise ValueError("historical pre-coding selection differs")
    if (policy.get("schema_version") != 1 or policy.get("id") != "coding-focused-20261019"
            or policy.get("phase") != "pre-formal-coding-relevance"
            or policy.get("historical_selection") != "selection-pre-coding-20261019.json"
            or policy.get("source_lock_sha256") != selection["source_lock_sha256"]
            or policy.get("catalog_sha256") != selection["catalog_sha256"]
            or policy.get("uses_solution_or_test_body_or_model_scores") is not False
            or policy.get("support_identities") != list(SUPPORT)
            or policy.get("reserved_pilot_identities") != list(PILOTS)
            or policy.get("deep_class_counts") != {"A": 7, "B": 1}):
        raise ValueError("coding policy scope/source binding differs")
    source = json.loads((HERE / "source-lock.json").read_text())["sources"]["terminal-bench"]
    if policy.get("terminal_bench_source") != {
            "suite": "terminal-bench", "git_commit": source["git_commit"],
            "archive_sha256": source["artifact"]["sha256"], "bytes": source["artifact"]["bytes"]}:
        raise ValueError("coding policy Terminal-Bench source receipt differs")
    tb_rows = {row["identity"]: row for row in catalog["tasks"] if row["suite"] == "terminal-bench"}
    decisions = policy.get("tasks", [])
    classes = {row["identity"]: row["class"] for row in decisions}
    if len(decisions) != len(classes) or set(classes) != set(tb_rows):
        raise ValueError("coding policy identities must be complete and unique")
    for decision in decisions:
        row = tb_rows[decision["identity"]]
        if (decision["instruction_sha256"] != row["instruction_sha256"]
                or decision["source_task_path"] != row["source_task_path"]
                or not decision.get("reason") or decision.get("confidence") not in {"high", "medium"}
                or type(decision.get("ambiguous")) is not bool):
            raise ValueError("coding decision public instruction/source binding differs")
    decision_sha = hashlib.sha256(json.dumps(decisions, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if decision_sha != CODING_DECISIONS_SHA256 or Counter(classes.values()) != {"A": 43, "B": 14, "C": 32}:
        raise ValueError("coding classifications differ from reviewed public-instruction decisions")
    eligible = [row for identity, row in tb_rows.items() if classes[identity] == "A" or identity in SUPPORT]
    if len(eligible) != 45 or any(not row["selection_eligible"] for row in eligible):
        raise ValueError("coding relevance does not override original-source eligibility")
    revised = copy.deepcopy(selection)
    seed = selection["selection_policy"]["seed"]
    cohort = stratified(eligible, 45, seed + ":terminal-bench", PILOTS)
    coding = [row for row in cohort if classes[row["identity"]] == "A"]
    deep = stratified(coding, 7, seed + ":deep:terminal-bench", PILOTS[:2])
    deep.append(tb_rows[PILOTS[2]])
    for field, replacements in (("task_identities", [row["identity"] for row in cohort]),
                                ("deep_subset_identities", [row["identity"] for row in deep])):
        indices = [i for i, identity in enumerate(revised[field]) if identity.startswith("terminal-bench:")]
        for index, identity in zip(indices, replacements):
            revised[field][index] = identity
    rows = {row["identity"]: row for row in catalog["tasks"]}
    selected = [rows[identity] for identity in revised["task_identities"]]
    for field, output in (("canonical_lineage", "known_lineage_duplicates"), ("instruction_sha256", "exact_instruction_duplicates")):
        duplicates = duplicate_groups(selected, field)
        if duplicates:
            raise ValueError("coding selection has duplicate lineage or original instruction")
        revised["canonical_dedup"][output] = duplicates
    revised["canonical_dedup"]["image_digest_resolution_pending"] = [row["identity"] for row in selected if row["image_digest"] is None]
    revised["coverage"]["terminal-bench"] = {
        "selected": len(cohort), "eligible_population": len(tb_rows), "coding_policy_population": len(eligible),
        "coding_class": dict(sorted(Counter(classes[row["identity"]] for row in cohort).items())),
        "repository_or_category": dict(sorted(Counter(primary(row) for row in cohort).items())),
        "difficulty": dict(sorted(Counter(row["difficulty"] for row in cohort).items())),
        "build_character_hint": dict(sorted(Counter(row["build_character_hint"] for row in cohort).items()))}
    revised["selection_policy"]["reserved_standard_pilot_identities"] = list(PILOTS)
    revised["selection_policy"]["reason"] = "coding-focused source cohort; original eligibility, coding relevance and runtime qualification are separate"
    revised["selection_policy"]["coding_revision"] = {
        "id": policy["id"], "policy_file": "coding-cohort-20261019.json",
        "previous_selection_sha256": policy["previous_selection_sha256"],
        "reviewed_decisions_sha256": decision_sha, "support_identities": list(SUPPORT),
        "deep_class_counts": policy["deep_class_counts"], "runtime_qualification_transferred": False}
    return revised


def build_pre_coding_selection(catalog, source_lock_sha256, catalog_sha256, seed=SEED):
    tasks = catalog["tasks"]
    identities = [task["identity"] for task in tasks]
    if len(set(identities)) != len(identities):
        raise ValueError("catalog contains duplicate suite-qualified identities")
    selected, deep, coverage = [], [], {}
    for suite, number in COUNTS.items():
        available = [task for task in tasks if task["suite"] == suite and task["selection_eligible"]]
        reserve = tuple(identity for identity in HISTORICAL_PILOTS if identity.startswith(suite + ":"))
        cohort = stratified(available, number, seed + ":" + suite, reserve)
        subset = stratified(cohort, DEEP[suite], seed + ":deep:" + suite, reserve)
        selected += cohort
        deep += [task["identity"] for task in subset]
        coverage[suite] = {"selected": len(cohort), "eligible_population": len(available),
                           "repository_or_category": dict(sorted(Counter(primary(task) for task in cohort).items())),
                           "difficulty": dict(sorted(Counter(task["difficulty"] for task in cohort).items())),
                           "build_character_hint": dict(sorted(Counter(task["build_character_hint"] for task in cohort).items()))}
    lineage_duplicates = duplicate_groups(selected, "canonical_lineage")
    instruction_duplicates = duplicate_groups(selected, "instruction_sha256")
    if lineage_duplicates or instruction_duplicates:
        raise ValueError("selected cohort has duplicate known lineage or identical original instruction; resolve rather than silently replacing tasks")
    initial = {"schema_version": 1, "status": "source_ids_pinned_runtime_and_image_lineage_pending", "runtime_qualified": False,
            "source_lock_sha256": source_lock_sha256, "catalog_sha256": catalog_sha256,
            "selection_policy": {"seed": seed, "algorithm": "round-robin repository/category; within each stratum balance difficulty then SHA-256 rank",
                                 "counts": COUNTS, "deep_subset_counts": DEEP, "exclude_declared_gpu": True,
                                 "exclude_declared_environment_bindings": True, "reason": "initial CPU source cohort; execution gates remain visible",
                                 "reserved_standard_pilot_identities": list(HISTORICAL_PILOTS), "uses_solution_or_test_body_or_model_scores": False},
            "task_identities": [task["identity"] for task in selected], "deep_subset_identities": deep,
            "coverage": coverage,
            "canonical_dedup": {"task_identity": "suite-qualified official ID", "known_lineage_duplicates": lineage_duplicates,
                                "exact_instruction_duplicates": instruction_duplicates, "image_digest_resolution_pending": [task["identity"] for task in selected],
                                "cross_suite_dedup_complete": False, "display_name_inequality_is_proof": False,
                                "basis": "known canonical issue/task lineage + exact original instruction; pinned image identities remain unresolved"}}

    policy_path = HERE / "cohort-revision-20261019.json"
    policy = json.loads(policy_path.read_text())
    historical = HERE / "selection-pre-feasibility-20261019.json"
    if policy.get("historical_selection") != historical.name:
        raise ValueError("historical selection snapshot path differs")
    result = revise_preformal_cohort(initial, catalog, policy, historical.read_bytes())
    result["selection_policy"]["feasibility_revision"]["policy_sha256"] = digest(policy_path)
    return result


def build_selection(catalog, source_lock_sha256, catalog_sha256, seed=SEED):
    result = build_pre_coding_selection(catalog, source_lock_sha256, catalog_sha256, seed)
    coding_policy_path = HERE / "coding-cohort-20261019.json"
    coding_policy = json.loads(coding_policy_path.read_text())
    result = revise_coding_cohort(result, catalog, coding_policy, (HERE / "selection-pre-coding-20261019.json").read_bytes())
    result["selection_policy"]["coding_revision"]["policy_sha256"] = digest(coding_policy_path)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=HERE / "catalog.json")
    parser.add_argument("--source-lock", type=Path, default=HERE / "source-lock.json")
    parser.add_argument("--output", type=Path, default=HERE / "selection.json")
    parser.add_argument("--check", action="store_true", help="verify existing selection without writing")
    args = parser.parse_args()
    catalog = json.loads(args.catalog.read_text())
    source_sha = digest(args.source_lock)
    if catalog["source_lock_sha256"] != source_sha:
        raise ValueError("catalog source-lock fingerprint differs")
    result = build_selection(catalog, source_sha, digest(args.catalog))
    if args.check:
        if json.loads(args.output.read_text()) != result:
            raise ValueError("selection differs from deterministic source cohort")
    else:
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"tasks": len(result["task_identities"]), "deep_subset": len(result["deep_subset_identities"]), "status": result["status"], "runtime_qualified": False}))

if __name__ == "__main__":
    main()
