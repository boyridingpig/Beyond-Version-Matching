"""Combine three independently saved, label-free BinXray pairwise runs."""
import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODES = ('os', 'o1', 'o2')


def read(name):
    with (HERE / ('predictions-' + name + '.csv')).open(encoding='ascii') as stream:
        rows = list(csv.DictReader(stream))
    result = {(r['sample_id'], r['locator']): r for r in rows}
    assert len(result) == len(rows) == 60
    return result


def combine():
    sources = {name: read(name) for name in MODES}
    assert all(records.keys() == sources['os'].keys() for records in sources.values())
    fields = list(next(iter(sources['os'].values()))) + list(MODES)
    with (HERE / 'predictions-fullbank.csv').open('w', encoding='ascii', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator='\n')
        writer.writeheader()
        for key, example in sources['os'].items():
            result = dict(example)
            decisions = set()
            for mode in MODES:
                row = sources[mode][key]
                assert all(row[field] == example[field] for field in
                           ('sample_id', 'cve', 'opt', 'sha256', 'locator', 'function'))
                assert row['prediction'] in ('fixed', 'unpatched', 'indeterminate')
                result[mode] = row['prediction']
                if row['prediction'] != 'indeterminate':
                    decisions.add(row['prediction'])
            result['author_decision'] = ''  # The aggregation is a study decision.
            result['prediction'] = decisions.pop() if len(decisions) == 1 else 'indeterminate'
            if result['prediction'] != 'indeterminate':
                result['outcome'] = 'consistent_decisions'
            else:
                result['outcome'] = 'conflicting_decisions' if decisions else 'zero_decisions'
            writer.writerow(result)


if __name__ == '__main__':
    combine()
