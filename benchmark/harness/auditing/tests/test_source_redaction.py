"""The v2 source-only allowance never removes selected semantic evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditing.source_redaction import GOAL_SCHEMA, coverage
from auditing.gate import ADMISSION_CONTRACT


def frame(event, **fields):
    return dict(type='event', event=event, seq=1, timestampMs=1, monotonicNs='1', identity={}, **fields)


def schema_record():
    return frame('provider.payload', payload={'tools': [{'type': 'function', 'function': deepcopy(GOAL_SCHEMA)}]})


class SourceRedactionTests(unittest.TestCase):
    def test_worker_clocked_response_headers_are_covered_in_each_native_envelope(self):
        response = frame('provider.response', status=200, headers='[REDACTED]',
                         clockDomain='pi-worker-hrtime:12345678-1234-4abc-8abc-123456789abc')
        settled = dict(event='pi-gate-settled', call_id='transport-1', failure=None,
                       usage=dict(output_tokens=2), binding=dict(admission_contract=ADMISSION_CONTRACT))
        records = [(response, ['headers']),
                   (dict(event='pi-worker', native=response), ['native', 'headers']),
                   (dict(event='agentsfs-worker', raw=dict(event='pi-worker', native=response)),
                    ['raw', 'native', 'headers']),
                   (dict(event='crab-worker', raw=dict(event='pi-worker', native=response)),
                    ['raw', 'native', 'headers'])]
        legacy = coverage([frame('provider.response', status=200, headers='[REDACTED]'), settled])
        for record, path in records:
            with self.subTest(path=path):
                proof = coverage([record, settled])
                self.assertEqual(proof['allowed_redactions'][0]['path'], path)
                self.assertEqual(proof['filtered_diagnostic_responses'], [dict(row=0, path=path)])
                self.assertEqual(proof['complete_semantic_projection_sha256'],
                                 legacy['complete_semantic_projection_sha256'])
                self.assertNotEqual(proof['source_events_sha256'], legacy['source_events_sha256'])

    def test_worker_clocked_headers_reject_unknown_envelope_and_domain(self):
        response = frame('provider.response', status=200, headers='[REDACTED]',
                         clockDomain='pi-worker-hrtime:12345678-1234-4abc-8abc-123456789abc')
        settled = dict(event='pi-gate-settled', call_id='transport-1', failure=None,
                       usage=dict(output_tokens=2), binding=dict(admission_contract=ADMISSION_CONTRACT))
        invalid_domains = [None, 1, True, [], {}, '', 'pi-worker-hrtime:',
                           'other:12345678-1234-4abc-8abc-123456789abc',
                           'pi-worker-hrtime:12345678-1234-1abc-8abc-123456789abc',
                           'pi-worker-hrtime:12345678-1234-4abc-7abc-123456789abc',
                           'pi-worker-hrtime:12345678-1234-4ABC-8ABC-123456789ABC',
                           'pi-worker-hrtime:12345678-1234-4abc-8abc-123456789abc\n']
        invalid = [dict(response, clockDomain=value) for value in invalid_domains]
        invalid.extend([dict(response, unknown=True), dict(response, status=500),
                        dict(response, type='response'), dict(response, event='other'),
                        dict(response, headers=dict(other='[REDACTED]'))])
        for field in ('seq', 'timestampMs', 'monotonicNs', 'identity'):
            invalid.append({key: value for key, value in response.items() if key != field})
        for index, record in enumerate(invalid):
            with self.subTest(case=index), self.assertRaisesRegex(ValueError, 'unknown source redaction locator'):
                coverage([record, settled])

    def test_only_exact_goal_schema_locator_is_covered_and_full_source_is_bound(self):
        original = schema_record()
        proof = coverage([original])
        self.assertEqual(proof['allowed_redactions'][0]['path'],
                         ['payload', 'tools', 0, 'function', 'parameters', 'properties', 'token_budget'])
        changed = deepcopy(original)
        changed['payload']['model'] = 'another-public-model'
        other = coverage([changed])
        self.assertNotEqual(proof['source_events_sha256'], other['source_events_sha256'])
        self.assertNotEqual(proof['allowed_redactions'], other['allowed_redactions'])
        self.assertEqual(proof['complete_semantic_projection_sha256'], other['complete_semantic_projection_sha256'])

    def test_schema_description_name_and_unknown_keys_cannot_borrow_allowance(self):
        for field, value in [('name', 'other_tool'), ('description', 'Changed.'), ('unknown', True)]:
            with self.subTest(field=field):
                record = schema_record()
                record['payload']['tools'][0]['function'][field] = value
                with self.assertRaisesRegex(ValueError, 'unknown source redaction locator'):
                    coverage([record])
        record = schema_record()
        record['payload']['tools'].append(deepcopy(record['payload']['tools'][0]))
        with self.assertRaisesRegex(ValueError, 'duplicate Goal tool'):
            coverage([record])

    def test_unknown_metadata_and_task_file_redactions_fail_closed(self):
        for record in [dict(event='unrecognized', payload={'token_budget': '[REDACTED]'}),
                       dict(event='public-file', path='answer.txt', content='[REDACTED]')]:
            with self.subTest(event=record['event']), self.assertRaisesRegex(ValueError, 'unknown source redaction locator'):
                coverage([record])

    def test_selected_tool_arguments_and_results_reject_redaction(self):
        start = frame('sdk', native=dict(type='tool_execution_start', toolCallId='call-1', toolName='write',
                                         args=dict(path='answer.txt', content='answer')))
        end = frame('sdk', native=dict(type='tool_execution_end', toolCallId='call-1', toolName='write',
                                       result=dict(content=[dict(type='text', text='Saved.')]), isError=False))
        for location in ('arguments', 'result'):
            records = deepcopy([start, end])
            if location == 'arguments':
                records[0]['native']['args']['content'] = '[REDACTED]'
            else:
                records[1]['native']['result']['content'][0]['text'] = '[REDACTED]'
            with self.subTest(location=location), self.assertRaisesRegex(ValueError, 'selected semantic'):
                coverage(records)

    def test_opaque_filtered_headers_require_independent_successful_transport_facts(self):
        response = frame('provider.response', status=200, headers='[REDACTED]')
        settled = dict(event='pi-gate-settled', call_id='transport-1', failure=None,
                       usage=dict(output_tokens=2), binding=dict(admission_contract=ADMISSION_CONTRACT))
        proof = coverage([response, settled])
        self.assertEqual(len(proof['filtered_diagnostic_responses']), 1)
        self.assertEqual(proof['independent_transport_facts'][0]['call_id'], 'transport-1')
        with self.assertRaisesRegex(ValueError, 'independent clean transport facts'):
            coverage([response])
        for mutation in (dict(failure='upstream failed'), dict(usage=None), dict(binding={})):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, 'independent clean transport facts'):
                coverage([response, dict(settled, **mutation)])
        with self.assertRaisesRegex(ValueError, 'unknown source redaction locator'):
            coverage([dict(response, status=500), settled])
