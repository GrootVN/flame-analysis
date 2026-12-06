"""Evaluate frozen, independently adjudicated alerts and deduplication fixtures.

Regression fixtures are not evidence of real-world accuracy. Never tune a rule or
merge mapping using a held-out corpus and then report it as untouched evaluation.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
from .evidence import application_provenance
from .findings import consolidate


def wilson_upper(false, total):
    if not total:
        return None
    z = 1.959963984540054  # upper endpoint of a two-sided 95% Wilson interval
    proportion = false / total
    return (proportion + z*z/(2*total) + z*math.sqrt(proportion*(1-proportion)/total + z*z/(4*total*total))) / (1 + z*z/total)


def evaluate(corpus):
    if corpus.get('schemaVersion') != 'flame-validation-v1' or corpus.get('kind') not in {'regression', 'held_out'}:
        raise ValueError('Expected a versioned regression or held_out corpus')
    alerts = corpus.get('alerts', [])
    ids = [a['id'] for a in alerts]
    if len(ids) != len(set(ids)):
        raise ValueError('Alert IDs must be unique')
    counts = {'true_positive': 0, 'false_positive': 0, 'unknown': 0}
    for alert in alerts:
        label = alert['label']
        if label not in counts:
            raise ValueError('Invalid alert adjudication')
        if label != 'unknown' and not all(alert.get(k) for k in ('reviewer', 'evidence')):
            raise ValueError('Adjudications need reviewer and evidence references')
        counts[label] += 1
    total = counts['true_positive'] + counts['false_positive']
    fp = counts['false_positive']
    upper = wilson_upper(fp, total)
    # A true FPR needs an explicitly independently labeled negative population;
    # it cannot be derived from only the scanner's reported warnings.
    negatives = corpus.get('negativeCases', [])
    negative_ids = [case['id'] for case in negatives]
    if len(negative_ids) != len(set(negative_ids)):
        raise ValueError('Negative-case IDs must be unique')
    for case in negatives:
        if type(case.get('alerted')) is not bool or not all(case.get(k) for k in ('reviewer', 'evidence')):
            raise ValueError('Negative cases need an explicit alert outcome and independent evidence')
    negative_fp = sum(case['alerted'] for case in negatives)
    results = []
    case_ids = set()
    for case in corpus.get('dedupCases', []):
        if case['id'] in case_ids:
            raise ValueError('Dedup case IDs must be unique')
        case_ids.add(case['id'])
        observations = case['observations']
        expected = case['groups']
        flattened = [index for group in expected for index in group]
        if sorted(flattened) != list(range(len(observations))) or any(not group for group in expected):
            raise ValueError('Expected groups must partition all observations exactly once')
        # Compare full expected memberships, not just the number of findings.
        actual = consolidate([dict(o, validationIndex=i) for i, o in enumerate(observations)])
        actual_groups = sorted(sorted(o['validationIndex'] for o in f['observations']) for f in actual)
        expected_groups = sorted(sorted(group) for group in expected)
        results.append({'id': case['id'], 'passed': actual_groups == expected_groups,
                        'expected': expected_groups, 'actual': actual_groups})
    held_out = corpus['kind'] == 'held_out'
    if held_out and not all(corpus.get(k) for k in ('population', 'samplingProtocol', 'frozenAt', 'scannerProvenance')):
        raise ValueError('Held-out evaluation requires population, sampling protocol, freeze time and scanner provenance')
    return dict(schemaVersion='flame-validation-result-v1', kind=corpus['kind'], adjudications=counts,
                falseDiscoveryProportion=fp/total if total else None,
                falseDiscoveryUpper95=upper,
                falsePositiveRate=negative_fp/len(negatives) if negatives else None,
                negativePopulation=len(negatives),
                metricDefinition='FDP=FP/(TP+FP); FPR=FP/(FP+TN) only for explicit negative cases',
                belowTwoPercentObserved=fp/total < .02 if total else None,
                belowTwoPercentSupportedForDeclaredSample=bool(held_out and total and not counts['unknown'] and upper < .02),
                limitation='Sample-conditional estimates only; representative sampling and independent adjudication require human validation. No universal accuracy claim.',
                dedup=results, dedupPassed=bool(results) and all(r['passed'] for r in results))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('corpus', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    raw = args.corpus.read_bytes()
    try:
        result = evaluate(json.loads(raw))
    except (ValueError, KeyError, TypeError) as error:
        parser.exit(2, f'Invalid evaluation corpus: {error}\n')
    result.update(corpusSha256=hashlib.sha256(raw).hexdigest(), evaluatorProvenance=application_provenance())
    rendered = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(rendered+'\n', encoding='utf-8')
    print(rendered)
    raise SystemExit(1 if result['dedup'] and not result['dedupPassed'] else 0)


if __name__ == '__main__':
    main()
