"""Prepare BinXray inputs for this study's fixed Expat manifests. No truth input."""
import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'validation' / '.deps'))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from elftools.elf.elffile import ELFFile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def manifest(name, directory):
    with (directory / name).open(encoding='utf-8') as stream:
        return list(csv.DictReader(stream))


def function_bytes(path, locator, function):
    with locator.open('rb') as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name('.symtab') or elf.get_section_by_name('.dynsym')
        matches = {(s['st_value'], s['st_size'], s['st_shndx'])
                   for s in symbols.get_symbol_by_name(function) or []
                   if s['st_info']['type'] == 'STT_FUNC' and s['st_size'] > 0
                   and isinstance(s['st_shndx'], int)}
        if len(matches) != 1:
            return None
        address, size, index = matches.pop()
        symbol_section = elf.get_section(index)
        assert symbol_section.name == '.text'
        address_base = symbol_section['sh_addr']
        text_hash = digest(symbol_section.data())
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name('.text')
        assert elf.header.e_machine == 'EM_AARCH64'
        assert text['sh_addr'] == address_base and digest(text.data()) == text_hash
        start = address - address_base
        assert 0 <= start < start + size <= text['sh_size']
        return address, text.data()[start:start + size]


def blocks_for(address, code):
    instructions = list(Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN).disasm(code, address))
    assert len(instructions) * 4 == len(code)
    end = address + len(code)
    starts = {address, end}
    transfers, assembly = {}, {}
    indirect = 0
    for ins in instructions:
        op, args = ins.mnemonic, ins.op_str
        conditional = op.startswith('b.') or op in ('cbz', 'cbnz', 'tbz', 'tbnz')
        direct = conditional or op in ('bl', 'b')
        destination = None
        if direct:
            immediate = re.search(r'#(-?0x[0-9a-f]+|-?[0-9]+)$', args)
            if immediate is None:
                raise ValueError('Missing direct target at ' + hex(ins.address))
            destination = int(immediate[1], 0)
            # IDA-style labels consumed by the authors' instruction normalizer.
            label = 'loc_' if address <= destination < end else 'sub_'
            args = args[:immediate.start()] + label + format(destination, 'X')
        terminal = conditional or op in ('b', 'br', 'ret', 'brk', 'hlt')
        if terminal:
            successors = []
            if destination is not None and address <= destination < end:
                successors.append(destination)
                starts.add(destination)
            if conditional and ins.address + 4 < end:
                successors.append(ins.address + 4)
            starts.add(ins.address + 4)
            transfers[ins.address] = successors
        if op == 'br':
            indirect += 1
        # Only registers are capitalized. Retain the labels recognized by bclass.
        args = re.sub(r'\b(?:[xwqvdshb][0-9]+|[xw]zr|sp|lr|fp|wsp)\b',
                      lambda m: m[0].upper(), args)
        assembly[ins.address] = [op.upper(), (op.upper() + ' ' + args).rstrip()]
    blocks = []
    boundaries = sorted(starts)
    for left, right in zip(boundaries, boundaries[1:]):
        successors = transfers.get(right - 4, [right] if right < end else [])
        blocks.append([left, list(dict.fromkeys(successors)),
                       [assembly[i] for i in range(left, right, 4)]])
    return {'blocks': blocks, 'indirect_branches': indirect}


def features(row, locator_column, function, directory):
    path = directory / row['path']
    assert digest(path.read_bytes()) == row['sha256']
    locator = directory / row[locator_column]
    located = function_bytes(path, locator, function)
    if located is None:
        return None
    return blocks_for(*located)


def prepare(output, mode):
    cases = {case['cve']: case['primary_patch_function'] for case in
             json.loads((ROOT / 'data' / 'cases.json').read_text())}
    refs, targets = {}, []
    builds = ROOT / 'builds'
    reference_root = builds if mode == 'os' else ROOT / 'experiments' / 'reference_opt'
    for row in manifest('references.csv', reference_root):
        key = row['cve'] + '@' + row['opt']
        refs.setdefault(key, {})[row['side']] = features(row, 'path', cases[row['cve']], reference_root)
    for row in manifest('targets.csv', builds):
        case = {key: row[key] for key in ('sample_id', 'cve', 'opt', 'sha256')}
        for locator, column in [('stripped', 'path'), ('companion', 'unstripped_path')]:
            case[locator] = features(row, column, cases[row['cve']], builds)
        targets.append(case)
    assert len(cases) == 5 and len(targets) == 30 and len({r['sample_id'] for r in targets}) == 30
    output.write_text(json.dumps({'refs': refs, 'functions': cases, 'targets': targets},
                                 separators=(',', ':')), encoding='ascii')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output', type=Path)
    parser.add_argument('--reference', choices=('os', 'matched'), default='os')
    args = parser.parse_args()
    prepare(args.output, args.reference)
