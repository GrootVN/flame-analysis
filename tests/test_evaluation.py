import json
from pathlib import Path
import unittest
from flame.evaluation import evaluate


class EvaluationTests(unittest.TestCase):
    def test_adjudication_denominators_unknowns_and_sample_size(self):
        corpus=dict(schemaVersion='flame-validation-v1',kind='held_out',population='declared test sample',samplingProtocol='independent sample',frozenAt='2026-12-05',scannerProvenance='sha256:engine',alerts=[dict(id='one',label='true_positive',reviewer='reviewer',evidence='case/one')])
        result=evaluate(corpus)
        self.assertEqual(result['falseDiscoveryProportion'],0)
        self.assertGreater(result['falseDiscoveryUpper95'],.02)
        self.assertFalse(result['belowTwoPercentSupportedForDeclaredSample'])
        self.assertIsNone(result['falsePositiveRate'])
        corpus['alerts']=[dict(id=str(i),label='true_positive',reviewer='reviewer',evidence=f'case/{i}') for i in range(200)]
        self.assertTrue(evaluate(corpus)['belowTwoPercentSupportedForDeclaredSample'])
        corpus['alerts'].append(dict(id='unknown',label='unknown'))
        self.assertFalse(evaluate(corpus)['belowTwoPercentSupportedForDeclaredSample'])

    def test_fpr_requires_negative_population_and_is_not_fdp(self):
        corpus=dict(schemaVersion='flame-validation-v1',kind='regression',alerts=[dict(id='alert',label='false_positive',reviewer='reviewer',evidence='a')],negativeCases=[dict(id='n1',alerted=True,reviewer='reviewer',evidence='n1'),dict(id='n2',alerted=False,reviewer='reviewer',evidence='n2')])
        result=evaluate(corpus)
        self.assertEqual(result['falsePositiveRate'],.5)
        self.assertEqual(result['falseDiscoveryProportion'],1)
        self.assertFalse(result['belowTwoPercentSupportedForDeclaredSample'])

    def test_dedup_corpus_preserves_membership_and_disagreements(self):
        corpus=json.loads((Path(__file__).parent/'fixtures/validation/dedup.json').read_text())
        result=evaluate(corpus)
        self.assertTrue(result['dedupPassed'])
        self.assertIsNone(result['falseDiscoveryProportion'])
        corpus['dedupCases'][0]['groups']=[[0],[1]]
        self.assertFalse(evaluate(corpus)['dedupPassed'])

    def test_invalid_adjudications_cannot_silently_count_as_true_positives(self):
        for alert in (dict(id='a',label='false_positive'),dict(id='a',label='invented')):
            with self.assertRaises(ValueError):
                evaluate(dict(schemaVersion='flame-validation-v1',kind='regression',alerts=[alert]))
        with self.assertRaises(ValueError):
            evaluate(dict(schemaVersion='flame-validation-v1',kind='held_out',alerts=[]))
