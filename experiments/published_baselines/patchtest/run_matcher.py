"""Python 2.7 driver for the unchanged, hash-pinned BinXray ISSTA artifact."""
from __future__ import print_function
import argparse
import csv
import hashlib
import json
import os
import sys

CHECKSUMS = {'compare.py': '72d6c2659ce91d6c2a82bbcf5a10521525c1530040b3bddc019b9dd2e9af8f48',
             'bclass.py': 'a6f47db20b33576f9831a5396281f867aef73aa0eed19e3af538db17925fd784'}


def load_authors(directory):
    for name, digest in CHECKSUMS.items():
        with open(os.path.join(directory, name), 'rb') as stream:
            assert hashlib.sha256(stream.read()).hexdigest() == digest
    sys.path.insert(0, directory)
    import compare
    return compare


def make_function(api, name, features):
    if features is None:
        return None
    rows = features['blocks']
    result = api.BFunc(rows[0][0])
    result.name = name
    blocks = {addr: api.BBasicBlock(hex(addr)) for addr, _, _ in rows}
    for address, outgoing, assembly in rows:
        block = blocks[address]
        for destination in outgoing:
            block.add_succs(hex(destination))
            blocks[destination].add_preds(hex(address))
        for offset, (op, text) in enumerate(assembly):
            pc = address + offset * 4
            instruction = api.BInstr(pc)
            instruction.address = hex(pc)
            instruction.mnem = str(op)
            instruction.disasm = str(text)
            block.add_instr(instruction)
        block.precess_bb()
        result.add_bb(block)
    return result


def run(args):
    api = load_authors(args.source)
    with open(args.features) as stream:
        inputs = json.load(stream)
    signatures = {}
    for ref_key, reference in inputs['refs'].items():
        cve = ref_key.split('@')[0]
        name = inputs['functions'][cve]
        functions = {side: make_function(api, name, data) for side, data in reference.items()}
        # Replace only the function that loads their hard-coded pickle path.
        api.read_func_info = lambda _, version: functions[version]
        signatures[ref_key] = api.extract_sig(name, 'pre', 'fix')
    fields = ['sample_id', 'cve', 'opt', 'sha256', 'locator', 'function', 'prediction',
              'outcome', 'author_decision', 'target_blocks', 'unresolved_indirect_branches']
    with open(args.output, 'wb') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator='\n')
        writer.writeheader()
        for row in inputs['targets']:
            cve = row['cve']
            name = inputs['functions'][cve]
            reference_opt = args.reference_opt or ('Os' if cve + '@Os' in signatures else row['opt'])
            ref_key = cve + '@' + reference_opt
            for mode in ('stripped', 'companion'):
                feature = row[mode]
                output = {key: row[key] for key in fields[:4]}
                output.update(locator=mode, function=name, prediction='indeterminate',
                              author_decision='', target_blocks='', unresolved_indirect_branches='')
                if feature is None:
                    output['outcome'] = 'target_function_unlocated'
                elif signatures[ref_key] is None:
                    output['outcome'] = 'reference_function_unlocated'
                else:
                    output['target_blocks'] = len(feature['blocks'])
                    output['unresolved_indirect_branches'] = feature['indirect_branches']
                    api.read_func_info = lambda _, version: make_function(api, name, feature)
                    func = api.load_target_func(name, row['sample_id'])
                    decision, _ = api.match_decision(func, signatures[ref_key])
                    output['author_decision'] = decision
                    prefix = decision.split()[0]
                    output['prediction'] = {'P': 'fixed', 'V': 'unpatched'}.get(prefix, 'indeterminate')
                    output['outcome'] = 'decision' if prefix in ('P', 'V') else 'engine_abstention'
                writer.writerow(output)
                stream.flush()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('source')
    parser.add_argument('features')
    parser.add_argument('output')
    parser.add_argument('--reference-opt', choices=['Os', 'O1', 'O2'])
    run(parser.parse_args())
