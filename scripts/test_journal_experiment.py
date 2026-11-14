"""Experiments must preserve current safety code and reject source/mode drift."""
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('journal_builder',Path(__file__).with_name('build-journal-experiment.py'))
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)


class JournalExperimentTests(unittest.TestCase):
    def test_source_replacement_rejects_missing_or_duplicate_anchors(self):
        for text in ['none','anchor anchor']:
            with self.assertRaisesRegex(ValueError,'source_anchor_changed'):
                builder.once(text,'anchor','replacement')

    def test_unsafe_and_unbounded_modes_are_not_experiment_variants(self):
        for mode in ['off','memory','wal','truncate','PERSIST','']:
            with self.assertRaisesRegex(ValueError,'bounded_journal_mode_required'):
                builder.core_overlay('', 'eventstore', mode)

    def test_current_connection_policy_is_retained_in_the_source_overlay(self):
        root=Path(__file__).resolve().parents[1]
        for package,name in [('eventstore','store.go'),('eventcollector','collector.go')]:
            source=(root/'internal'/package/name).read_text()
            changed=builder.core_overlay(source,package,'persist')
            self.assertIn('sqlitepolicy.Open(o.Path, o.MaxBytes,',changed)
            self.assertIn('PRAGMA synchronous=EXTRA',changed)
            self.assertIn('synchronous != 3',changed)
            self.assertIn('journalMode != "persist"',changed)
            self.assertNotIn('PRAGMA synchronous=FULL',changed)


if __name__=='__main__':unittest.main()
