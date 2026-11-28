"""Candidate checks for documentation and instruction-plugin repositories.

Security files stay pinned; ordinary documents may change. New executable code
requires an explicit project test profile, rather than passing a starter check.
The proposed workflow invokes this script from its exact checked-out revision.
"""
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
MODE = 'documentation'
CONTROL_HASHES = {'AGENTS.md': '6f06c0489d85f3e3f2b0aa4dcc5e11eab9dd5b919d86d2d7372a02cc645e24f8', 'CLAUDE.md': '88a8c314c96775644fbea3286a7e362a4150bf19445c90c243efe206731ddaf1', '.github/CODEOWNERS': 'eef8eb30c5098f478b980ed0cf902007aad961ca0f2e5bfff7a49d7a22b92449'}
ALLOWED_CODE = ('.github/workflows/project_checks.py',)
CODE_SUFFIXES = {'.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.sh',
                 '.ps1', '.rb', '.rs', '.go', '.java', '.c', '.cpp', '.h',
                 '.cs', '.php', '.swift', '.kt', '.html', '.htm'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def path(value):
    require(isinstance(value, str) and value and not value.startswith('/')
            and '\\' not in value and all(x not in ('', '.', '..') for x in value.split('/')),
            'Unsafe repository path')
    return value


def json_value(raw, name):
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, 'Duplicate JSON key in ' + name)
            out[key] = value
        return out
    def nonfinite(_):
        raise ValueError('Non-finite JSON value in ' + name)
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=nonfinite)


def plugin_package(files):
    market = json_value(files['.claude-plugin/marketplace.json'], '.claude-plugin/marketplace.json')
    require(isinstance(market, dict) and isinstance(market.get('plugins'), list)
            and bool(market['plugins']), 'Marketplace must declare its plugins')
    names = set()
    for item in market['plugins']:
        require(isinstance(item, dict) and isinstance(item.get('name'), str)
                and re.fullmatch('[a-z0-9]+(?:-[a-z0-9]+)*', item['name'])
                and item['name'] not in names, 'Invalid or duplicate plugin name')
        names.add(item['name'])
        source = item.get('source')
        require(isinstance(source, str) and source.startswith('./plugins/'),
                'Plugin source must be a repository-local plugin directory')
        prefix = path(source[2:])
        manifest = prefix + '/.claude-plugin/plugin.json'
        require(manifest in files, 'Missing plugin manifest: ' + manifest)
        plugin = json_value(files[manifest], manifest)
        require(isinstance(plugin, dict) and plugin.get('name') == item['name']
                and isinstance(plugin.get('version'), str)
                and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?', plugin['version']),
                'Plugin name/version differs from its declared package')
        for group in ('agents', 'commands', 'skills'):
            for entry in plugin.get(group, []):
                require(isinstance(entry, str) and entry.startswith('./'),
                        'Component path must be plugin-local')
                target = prefix + '/' + path(entry[2:])
                if group == 'skills':
                    target += '/SKILL.md'
                require(target in files, 'Missing declared plugin component: ' + target)
        components = plugin.get('components', {})
        require(isinstance(components, dict), 'Invalid plugin component declarations')
        for group, entries in components.items():
            require(group in ('agents', 'commands', 'skills') and isinstance(entries, list),
                    'Unknown plugin component group')
            for entry in entries:
                require(isinstance(entry, str) and re.fullmatch('[a-z0-9]+(?:-[a-z0-9]+)*', entry),
                        'Invalid component name')
                target = prefix + '/' + group + '/' + entry + ('/SKILL.md' if group == 'skills' else '.md')
                require(target in files, 'Missing declared plugin component: ' + target)
    return len(names)


def check_tree(files, *, mode=MODE, controls=CONTROL_HASHES, allowed_code=ALLOWED_CODE):
    require(mode in ('documentation', 'plugin'), 'An appropriate project check profile is required')
    require(isinstance(files, dict) and 0 < len(files) <= 10000, 'Empty or oversized tracked source')
    require(set(controls) >= {'AGENTS.md', 'CLAUDE.md', '.github/CODEOWNERS'},
            'Reviewed instruction and ownership hashes are mandatory')
    for name, expected in controls.items():
        require(name in files and hashlib.sha256(files[name]).hexdigest() == expected,
                'Reviewed control file is missing or changed: ' + name)
    documents = 0
    for name, raw in files.items():
        path(name)
        require(isinstance(raw, bytes) and len(raw) <= 2 * 1024 * 1024, 'Unsupported source file size')
        suffix = PurePosixPath(name).suffix.lower()
        if suffix in CODE_SUFFIXES:
            require(name in allowed_code, 'Executable source requires actual project tests: ' + name)
            if suffix == '.py':
                ast.parse(raw.decode('utf-8'), filename=name)
        if suffix == '.json':
            json_value(raw, name)
        if suffix == '.md':
            text = raw.decode('utf-8')
            require('\0' not in text, 'NUL byte in a document: ' + name)
            documents += 1
    require(documents > 0, 'No readable project documentation')
    plugins = plugin_package(files) if mode == 'plugin' else 0
    require(mode == 'plugin' or '.claude-plugin/marketplace.json' not in files,
            'Plugin content requires its package validation profile')
    return {'controls_checked': True, 'documents_checked': documents,
            'plugin_packages_checked': plugins, 'application_behavior_tested': False,
            'executable_source_limited_to_reviewed_checks': True}


def tracked_source(root):
    root = root.resolve(strict=True)
    listing = subprocess.check_output(['git', 'ls-files', '--stage', '-z'], cwd=root)
    files = {}
    for item in listing.decode('utf-8').split('\0'):
        if not item:
            continue
        metadata, name = item.split('\t', 1)
        mode, _, stage = metadata.split()
        path(name)
        require(mode in ('100644', '100755') and stage == '0', 'Unsafe or unmerged tracked source: ' + name)
        current = root
        for part in name.split('/'):
            current /= part
            require(not current.is_symlink(), 'Linked source is not permitted: ' + name)
        require(current.is_file() and current.stat().st_size <= 2 * 1024 * 1024,
                'Missing or oversized tracked source: ' + name)
        files[name] = current.read_bytes()
    return files


if __name__ == '__main__':
    print(json.dumps(check_tree(tracked_source(ROOT)), sort_keys=True))
