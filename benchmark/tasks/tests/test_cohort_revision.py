"""Focused tests for the authorized pre-formal feasibility revision."""
import copy
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import tempfile
from unittest.mock import patch
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import select_tasks as selector

SWAPS = {
    'swe-marathon:excel-clone': 'swe-marathon:vliw-kernel-optimization',
    'frontier-swe:cranelift-codegen-opt': 'frontier-swe:pyright-type-checking-optimization',
}


class CohortRevisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = json.loads((HERE / 'catalog.json').read_text())
        cls.selected = json.loads((HERE / 'selection-pre-coding-20261019.json').read_text())

    def inputs(self):
        policy = json.loads((HERE / 'cohort-revision-20261019.json').read_text())
        raw = (HERE / policy['historical_selection']).read_bytes()
        return json.loads(raw), policy, raw

    def test_only_authorized_full_and_deep_positions_change(self):
        old, _, _ = self.inputs()
        for key, count in [('task_identities', 100), ('deep_subset_identities', 20)]:
            self.assertEqual(len(self.selected[key]), count)
            self.assertEqual(self.selected[key], [SWAPS.get(identity, identity) for identity in old[key]])
            self.assertEqual(sum(a != b for a, b in zip(old[key], self.selected[key])), 2)
        self.assertTrue(set(self.selected['deep_subset_identities']) <= set(self.selected['task_identities']))

    def test_exact_old_bytes_and_revision_provenance_are_bound(self):
        old, policy, raw = self.inputs()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), 'c65fb49275e4ae0313833c482966741b0eb624e85ed7a4fd84b42995549e7414')
        self.assertEqual(policy['previous_selection_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(old['selection_policy']['seed'], self.selected['selection_policy']['seed'])
        self.assertEqual(policy['phase'], 'pre-formal-resource-and-credential-feasibility')
        self.assertFalse(policy['uses_solution_or_test_body_or_model_scores'])
        self.assertTrue(policy['authorization'] and policy['evidence'])
        self.assertTrue(all(swap['reason'] for swap in policy['replacements']))
        self.assertEqual(self.selected['selection_policy']['feasibility_revision']['policy_sha256'], selector.digest(HERE / 'cohort-revision-20261019.json'))
        self.assertFalse(self.selected['runtime_qualified'])

    def test_reproducible_with_catalog_reordered(self):
        changed = copy.deepcopy(self.catalog)
        changed['tasks'].reverse()
        actual = selector.build_pre_coding_selection(changed, selector.digest(HERE / 'source-lock.json'), selector.digest(HERE / 'catalog.json'))
        self.assertEqual(actual, self.selected)
        _, policy, raw = self.inputs()
        for bad in [raw + b'\n', raw.replace(b'20261011', b'20261012')]:
            with self.assertRaisesRegex(ValueError, 'historical selection'):
                selector.revise_preformal_cohort(json.loads(raw), self.catalog, policy, bad)

    def test_membership_counts_dedup_and_coverage_are_recomputed(self):
        rows = {row['identity']: row for row in self.catalog['tasks']}
        full = self.selected['task_identities']
        for key, counts in [('task_identities', selector.COUNTS), ('deep_subset_identities', selector.DEEP)]:
            ids = self.selected[key]
            self.assertEqual(len(ids), len(set(ids)))
            self.assertEqual(Counter(rows[identity]['suite'] for identity in ids), counts)
            self.assertTrue(all(rows[identity]['selection_eligible'] for identity in ids))
        for field in ['canonical_lineage', 'instruction_sha256']:
            self.assertEqual(len({rows[identity][field] for identity in full}), 100)
        for suite in selector.COUNTS:
            group = [rows[identity] for identity in full if rows[identity]['suite'] == suite]
            coverage = self.selected['coverage'][suite]
            for output, field in [('repository_or_category', None), ('difficulty', 'difficulty'), ('build_character_hint', 'build_character_hint')]:
                self.assertEqual(coverage[output], dict(Counter(row[field] if field else selector.primary(row) for row in group)))
        self.assertEqual(self.selected['canonical_dedup']['image_digest_resolution_pending'], full)
        self.assertFalse(self.selected['canonical_dedup']['cross_suite_dedup_complete'])
        self.assertEqual(self.selected['coverage']['frontier-swe']['build_character_hint'], {'native-language-work': 3, 'script-data-or-service': 2})

    def test_invalid_revision_scope_or_provenance_is_rejected(self):
        old, policy, raw = self.inputs()
        for change in ['wrong_suite', 'already_selected', 'unknown', 'missing_reason', 'missing_authorization', 'extra_replacement']:
            altered = copy.deepcopy(policy)
            if change == 'wrong_suite': altered['replacements'][0]['to'] = SWAPS['frontier-swe:cranelift-codegen-opt']
            elif change == 'already_selected': altered['replacements'][0]['to'] = 'swe-marathon:wasm-simd'
            elif change == 'unknown': altered['replacements'][0]['to'] = 'swe-marathon:unknown'
            elif change == 'missing_reason': altered['replacements'][0]['reason'] = ''
            elif change == 'missing_authorization': altered['authorization'] = ''
            else: altered['replacements'].append(copy.deepcopy(altered['replacements'][0]))
            with self.subTest(change=change), self.assertRaises(ValueError):
                selector.revise_preformal_cohort(old, self.catalog, altered, raw)

    def test_ineligible_and_duplicate_new_lineage_or_instruction_are_rejected(self):
        old, policy, raw = self.inputs()
        for field in ['selection_eligible', 'canonical_lineage', 'instruction_sha256']:
            catalog = copy.deepcopy(self.catalog)
            rows = {row['identity']: row for row in catalog['tasks']}
            replacement = rows[SWAPS['swe-marathon:excel-clone']]
            replacement[field] = False if field == 'selection_eligible' else rows['swe-marathon:wasm-simd'][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                selector.revise_preformal_cohort(old, catalog, policy, raw)


class CodingCohortTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads((HERE / 'catalog.json').read_text())
        self.current = json.loads((HERE / 'selection.json').read_text())
        self.previous_raw = (HERE / 'selection-pre-coding-20261019.json').read_bytes()
        self.previous = json.loads(self.previous_raw)

    def policy(self):
        return json.loads((HERE / 'coding-cohort-20261019.json').read_text())

    def test_all_reviewed_coding_tasks_and_only_two_support_tasks_are_selected(self):
        policy = self.policy()
        classes = {row['identity']: row['class'] for row in policy['tasks']}
        tb = [i for i in self.current['task_identities'] if i.startswith('terminal-bench:')]
        self.assertEqual(Counter(classes[i] for i in tb), {'A': 43, 'B': 2})
        self.assertEqual({i for i in tb if classes[i] == 'A'}, {i for i, value in classes.items() if value == 'A'})
        self.assertEqual({i for i in tb if classes[i] == 'B'}, {'terminal-bench:fix-git', 'terminal-bench:sqlite-with-gcov'})
        for key in ['task_identities', 'deep_subset_identities']:
            self.assertEqual([i for i in self.current[key] if not i.startswith('terminal-bench:')],
                             [i for i in self.previous[key] if not i.startswith('terminal-bench:')])
        deep = [i for i in self.current['deep_subset_identities'] if i.startswith('terminal-bench:')]
        self.assertEqual(Counter(classes[i] for i in deep), {'A': 7, 'B': 1})
        self.assertTrue({'terminal-bench:cancel-async-tasks', 'terminal-bench:build-cython-ext',
                         'terminal-bench:sqlite-with-gcov'} <= set(deep))
        self.assertEqual(hashlib.sha256(self.previous_raw).hexdigest(),
                         '7b681f85f9b58355ef1c6ea634ba47146ea342890bbeb9a4977a01995e83a39b')
        for identity in ['terminal-bench:distribution-search', 'terminal-bench:feal-linear-cryptanalysis']:
            row = next(row for row in policy['tasks'] if row['identity'] == identity)
            self.assertEqual(row['confidence'], 'medium')
            self.assertTrue(row['ambiguous'])

    def test_policy_rejects_missing_duplicate_forged_and_misbound_decisions(self):
        for mutation in ['missing', 'duplicate', 'forged', 'stale_instruction', 'source', 'catalog', 'unknown', 'support', 'source_receipt']:
            policy = self.policy()
            if mutation == 'missing': policy['tasks'].pop()
            elif mutation == 'duplicate': policy['tasks'].append(copy.deepcopy(policy['tasks'][0]))
            elif mutation == 'forged': policy['tasks'][0]['class'] = 'C'
            elif mutation == 'stale_instruction': policy['tasks'][0]['instruction_sha256'] = '0' * 64
            elif mutation == 'source': policy['source_lock_sha256'] = '0' * 64
            elif mutation == 'catalog': policy['catalog_sha256'] = '0' * 64
            elif mutation == 'unknown': policy['tasks'][0]['identity'] = 'terminal-bench:forged'
            elif mutation == 'source_receipt': policy['terminal_bench_source']['git_commit'] = '0' * 40
            else: policy['support_identities'][0] = 'terminal-bench:large-scale-text-editing'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                selector.revise_coding_cohort(self.previous, self.catalog, policy, self.previous_raw)
        with self.assertRaises(ValueError):
            selector.revise_coding_cohort(self.previous, self.catalog, self.policy(), self.previous_raw + b'\n')

    def test_normal_entry_regenerates_checks_and_rejects_stale_output_or_missing_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'selection.json'
            command = [sys.executable, str(HERE / 'select_tasks.py'), '--output', str(output)]
            subprocess.run(command, check=True, capture_output=True)
            first = output.read_bytes()
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(output.read_bytes(), first)
            self.assertEqual(json.loads(first), self.current)
            subprocess.run([*command, '--check'], check=True, capture_output=True)
            stale = json.loads(first)
            stale['deep_subset_identities'][0] = 'terminal-bench:log-summary-date-ranges'
            output.write_text(json.dumps(stale))
            self.assertNotEqual(subprocess.run([*command, '--check'], capture_output=True).returncode, 0)
            for name in ['cohort-revision-20261019.json', 'selection-pre-feasibility-20261019.json']:
                (Path(temporary) / name).write_bytes((HERE / name).read_bytes())
            with patch.object(selector, 'HERE', Path(temporary)), self.assertRaises(FileNotFoundError):
                selector.build_selection(self.catalog, self.previous['source_lock_sha256'], self.previous['catalog_sha256'])

    def test_source_hash_changes_and_ineligible_coding_task_fail_closed(self):
        for field, value in [('instruction_sha256', '0' * 64), ('selection_eligible', False)]:
            catalog = copy.deepcopy(self.catalog)
            row = next(row for row in catalog['tasks'] if row['identity'] == 'terminal-bench:build-cython-ext')
            row[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                selector.revise_coding_cohort(self.previous, catalog, self.policy(), self.previous_raw)


class ReplacementSourceContracts(unittest.TestCase):
    def source_definitions(self, catalog, identities):
        fixture = json.loads((HERE / 'tests/fixtures/cohort-public-definitions.json').read_text())
        self.assertEqual(fixture['source_lock_sha256'], selector.digest(HERE / 'source-lock.json'))
        rows = {row['identity']: row for row in catalog['tasks']}
        definitions = {}
        for identity in identities:
            if rows[identity]['suite'] == 'swe-bench-verified':
                continue
            public = fixture['definitions'][identity]
            self.assertEqual(set(public), {'task.toml', 'environment/Dockerfile'})
            for name, content in public.items():
                self.assertEqual(hashlib.sha256(content.encode()).hexdigest(),
                                 rows[identity]['definition_checksums'][name])
            definitions[identity] = public
        return definitions

    def test_selected_public_contracts_do_not_require_runtime_reports(self):
        from scoring_contract import parse_task_toml, discover_scoring
        selection = json.loads((HERE / 'selection-pre-coding-20261019.json').read_text())
        policy = json.loads((HERE / 'coding-cohort-20261019.json').read_text())
        self.assertEqual(policy['previous_selection_sha256'],
                         selector.digest(HERE / 'selection-pre-coding-20261019.json'))
        self.assertFalse(selection['runtime_qualified'])
        self.assertTrue(set(SWAPS.values()) <= set(selection['task_identities']))
        catalog = json.loads((HERE / 'catalog.json').read_text())
        rows = {row['identity']: row for row in catalog['tasks']}
        maximum = {key: max(rows[i]['declared_resources'].get(key, 0) for i in selection['task_identities']
                            if rows[i]['suite'] != 'swe-bench-verified') for key in ['cpus', 'memory_mb', 'storage_mb']}
        self.assertEqual(maximum, {'cpus': 16, 'memory_mb': 32768, 'storage_mb': 153600})
        definitions = self.source_definitions(catalog, selection['task_identities'])
        self.assertEqual(len(definitions), 55)
        for identity, public in definitions.items():
            contract = discover_scoring(parse_task_toml(public['task.toml']), rows[identity]['suite'])
            self.assertFalse(any(stage.get('type') == 'cua' or stage.get('cua') for stage in contract['stages']))

    def test_checksum_bound_original_definitions_and_execution_contracts(self):
        from materialize import execution_public_task
        from scoring_contract import discover_scoring, load_runner_contract, parse_task_toml, require_supported_scoring, resolve_execution_contract
        import tempfile
        catalog = json.loads((HERE / 'catalog.json').read_text())
        definitions = self.source_definitions(catalog, list(SWAPS.values()))
        self.assertEqual(set(definitions), set(SWAPS.values()), 'normal checksum-verified archives required; no skip/download')
        for identity, expected in [(SWAPS['swe-marathon:excel-clone'], (4, 16384, 20480, True, 300, 28800, 600)),
                                   (SWAPS['frontier-swe:cranelift-codegen-opt'], (8, 32768, 51200, False, 2400, 72000, 86400))]:
            row = next(row for row in catalog['tasks'] if row['identity'] == identity)
            document = parse_task_toml(definitions[identity]['task.toml'])
            env = document['environment']
            self.assertEqual((env['cpus'], env['memory_mb'], env['storage_mb'], env['allow_internet'], env['build_timeout_sec'], document['agent']['timeout_sec'], document['verifier']['timeout_sec']), expected)
            scoring = discover_scoring(document, row['suite'])
            self.assertEqual(scoring['kind'], 'harbor_single_shell')
            self.assertEqual(scoring['environment_names'], [])
            self.assertEqual(scoring['stages'], [])
            with tempfile.TemporaryDirectory() as temporary:
                public = Path(temporary)
                (public / 'task.toml').write_text(definitions[identity]['task.toml'])
                self.assertEqual(require_supported_scoring({'identity': identity, 'public_dir': str(public), 'scoring_contract': scoring}), scoring)
            contract = resolve_execution_contract(execution_public_task(row, document), None, load_runner_contract(row['suite']))
            self.assertEqual(contract['phases']['agent']['effective']['network']['mode'], 'public' if env['allow_internet'] else 'no-network')
            self.assertEqual(contract['phases']['scorer']['effective']['timeout_sec'], expected[-1])
            self.assertFalse(contract['formal_qualified'])


if __name__ == '__main__':
    unittest.main()
