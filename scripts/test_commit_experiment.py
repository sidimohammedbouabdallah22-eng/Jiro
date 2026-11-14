"""Reject source drift rather than silently building a different experiment."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('builder', Path(__file__).with_name('build-commit-experiment.py'))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class CommitExperimentTests(unittest.TestCase):
    def test_replacement_requires_exactly_one_anchor(self):
        for source in ['no match', 'FULL FULL']:
            with self.assertRaisesRegex(ValueError, 'source_anchor_changed'):
                builder.replace_once(source, 'FULL', 'EXTRA')
        self.assertEqual(builder.replace_once('sync=FULL', 'FULL', 'EXTRA'), 'sync=EXTRA')


if __name__ == '__main__':
    unittest.main()
