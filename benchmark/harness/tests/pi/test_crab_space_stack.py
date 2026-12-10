"""A stacked CRAB bar must use the observations defining its total, not independent medians."""
import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import figures


def observed(values):
    rows = [dict(total=t, filesystem=f, process=p, metadata=m, id=(str(i),)) for i,(t,f,p,m) in enumerate(values)]
    chosen = figures.median_stack(rows)
    return tuple(chosen[k] for k in ('total','filesystem','process','metadata')) if chosen else None


class CrabStack(unittest.TestCase):
    def test_components_follow_the_total_median_row(self):
        # Independent medians would sum to 190, whereas the total median is 100.
        rows = [(10, 10, 0, 0), (100, 0, 90, 10), (101, 100, 1, 0)]
        self.assertEqual(observed(rows), (100, 0, 90, 10))

    def test_even_population_uses_the_lower_central_observation(self):
        self.assertEqual(observed([(10, 2, 7, 1), (20, 8, 10, 2)]),
                         (10, 2, 7, 1))

    def test_missing_middle_component_does_not_borrow_another_runs_fraction(self):
        self.assertEqual(observed([(10, 1, 8, 1), (20, None, 15, None), (30, 3, 25, 2)]), (20, None, 15, None))

    def test_empty_is_unavailable(self):
        self.assertIsNone(figures.median_stack([]))

    def test_ties_keep_identity_and_are_input_order_independent(self):
        rows = [dict(total=10, id=('ledger', 'cohort', n), process=n) for n in (3, 1, 2)]
        for ordered in (rows, list(reversed(rows))):
            chosen = figures.median_stack(ordered)
            self.assertEqual(chosen['id'], ('ledger', 'cohort', 2))
            self.assertEqual(chosen['process'], 2)


if __name__ == '__main__':
    unittest.main()
