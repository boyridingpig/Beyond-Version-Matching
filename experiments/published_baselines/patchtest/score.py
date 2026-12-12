"""Post-prediction scoring of frozen BinXray CSVs, after digest verification."""
import csv
import hashlib
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIGESTS = {
    'os': 'e2405256ff0f869a13fd4db3dcf3fb89cb1d7da428c56201f4a63b052a57eba4',
    'o1': 'f487b2ebbe843e73b76a11bf0f93bde53ff901c6ea4bf52ec721e16c0ae2407a',
    'o2': 'e2005b3a440e697fa9b962a67cbaf643e4204b1f6f345899a44fb42508fe22a3',
    'matched': '201beb8cc586e8aa06d824ee51637494cdf75100225c1b360e147431ba4b03e4',
    'fullbank': 'a3e2b293ab404f32e9478e59b7936a2a03808fa13a29d2216b1d5eb285d3112b',
}


def read(path):
    with path.open(encoding='utf-8') as stream:
        return list(csv.DictReader(stream))


def score():
    predictions = {}
    for mode, digest in DIGESTS.items():
        path = HERE / ('predictions-' + mode + '.csv')
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
        predictions[mode] = read(path)
    truth = {r['sample_id']: r for r in read(ROOT / 'results' / 'assessments.csv')}
    assert Counter((r['state'], r['candidate']) for r in truth.values()) == {
        ('A', '1'): 10, ('B', '1'): 10, ('C', '0'): 10}
    columns = ['references', 'locator', 'state', 'total', 'fixed', 'unpatched', 'indeterminate']
    with (HERE / 'scores.csv').open('w', encoding='ascii', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, lineterminator='\n')
        writer.writeheader()
        for budget, rows in predictions.items():
            assert len(rows) == len({(r['sample_id'], r['locator']) for r in rows}) == 60
            for locator in ('stripped', 'companion'):
                counts = {state: Counter() for state in 'ABC'}
                for row in rows:
                    if row['locator'] != locator:
                        continue
                    actual = truth[row['sample_id']]
                    assert all(row[k] == actual[k] for k in ('cve', 'sha256', 'opt'))
                    counts[actual['state']][row['prediction']] += 1
                for state, values in counts.items():
                    total = sum(values.values())
                    assert total == 10
                    writer.writerow(dict(references=budget, locator=locator, state=state,
                                         total=total, fixed=values['fixed'],
                                         unpatched=values['unpatched'], indeterminate=values['indeterminate']))


if __name__ == '__main__':
    score()
